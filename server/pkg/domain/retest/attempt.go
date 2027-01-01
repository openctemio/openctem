package retest

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/openctemio/contract/edgeprotect"

	"github.com/openctemio/openctem/server/pkg/domain/evidence"
)

// Attempt is what a re-run's evidence proves about the request it made.
type Attempt struct {
	// Found: the re-run reported at least one HTTP exchange.
	Found bool
	// URL is the request URL of the exchange considered (the one at the
	// finding's endpoint when there is one).
	URL string
	// EndpointMatches: that request went to the finding's own endpoint
	// (scheme, host, port, path and parameter names of its matched-at).
	EndpointMatches bool
	// Responded: an HTTP response came back.
	Responded bool
	// Status is the response status (0 without a response).
	Status int
	// Location is the response's redirect target ("" when none was recorded).
	Location string
	// Edge is what an edge protection (CDN or WAF) did with the request,
	// read from the response's headers and body. Direct when no vendor
	// marker is present: a bare 403 is the origin's own answer.
	Edge edgeprotect.Verdict
}

// AnalyzeAttempt reads a re-run's evidence: the exchange at the finding's
// endpoint when there is one, else the first exchange.
func AnalyzeAttempt(items []evidence.Item, matchedAt string) Attempt {
	want, wantOK := endpointKey(matchedAt)
	var first *evidence.Item
	for i := range items {
		it := &items[i]
		if it.Kind != evidence.KindHTTPExchange || it.HTTP == nil || it.HTTP.Request == nil {
			continue
		}
		if first == nil {
			first = it
		}
		if got, ok := endpointKey(it.HTTP.Request.URL); ok && wantOK && got == want {
			return attemptOf(it, true)
		}
	}
	if first == nil {
		return Attempt{}
	}
	return attemptOf(first, false)
}

func attemptOf(it *evidence.Item, matches bool) Attempt {
	a := Attempt{Found: true, URL: it.HTTP.Request.URL, EndpointMatches: matches}
	if r := it.HTTP.Response; r != nil && r.Status > 0 {
		a.Responded, a.Status = true, r.Status
		a.Edge = classifyEdge(r)
		for _, kv := range r.Headers {
			if strings.EqualFold(kv.Name, "Location") {
				a.Location = kv.Value
				break
			}
		}
	}
	return a
}

// classifyEdge runs the edge detector over a recorded response. The body
// is read as stored (text, or base64 decoded); a body that cannot be decoded
// is classified on headers alone.
func classifyEdge(r *evidence.HTTPResponse) edgeprotect.Verdict {
	h := http.Header{}
	for _, kv := range r.Headers {
		h.Add(kv.Name, kv.Value)
	}
	body := []byte(r.Body)
	if r.BodyEncoding == "base64" {
		b, err := base64.StdEncoding.DecodeString(r.Body)
		if err != nil {
			b = nil
		}
		body = b
	}
	return edgeprotect.Classify(r.Status, h, "", body)
}

// endpointKey is a URL reduced to what identifies an endpoint (Endpoint.key).
func endpointKey(raw string) (string, bool) {
	e, ok := ReadEndpoint(raw)
	if !ok {
		return "", false
	}
	return e.key(), true
}

// DisplayURL is a URL safe for a reason or a ticket: no userinfo, and query
// values replaced by "…" (a token in a URL must not reach Jira).
func DisplayURL(raw string) string {
	e, ok := ReadEndpoint(raw)
	if !ok {
		return displayUnreadable(raw)
	}
	shown := e.Origin() + e.Path
	if len(e.Params) > 0 {
		shown += "?" + strings.Join(e.Params, "=…&") + "=…"
	}
	return shown
}

// displayUnreadable shows a URL ReadEndpoint refused (and a relative one, as a
// redirect may give) without the user name and the query of an absolute one.
func displayUnreadable(raw string) string {
	raw = strings.TrimSpace(raw)
	scheme, rest, absolute := strings.Cut(raw, "://")
	if !absolute {
		return evidence.RedactText(raw)
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i] + "?…"
	}
	return evidence.RedactText(scheme + "://" + rest[strings.LastIndex(rest, "@")+1:])
}

// decideNotMatched turns a re-run that did not match into an outcome, from
// what its evidence proves. reached says whether a separate reachability
// probe (or the tool runtime) saw the target answer.
func decideNotMatched(a Attempt, matchedAt string, reached bool, unreachableDetail string, cls Class) Verdict {
	if !a.Found {
		if !reached {
			return Verdict{Outcome: OutcomeInconclusive, Code: ReasonUnreachable,
				Reason: "target unreachable: " + nonEmpty(unreachableDetail, "the reachability probe did not connect")}
		}
		return Verdict{Outcome: OutcomeNotReproduced, Code: ReasonNoEndpointProof,
			Reason: "the check did not match, but the sensor reported no request evidence, so it is not proven that " +
				nonEmpty(DisplayURL(matchedAt), "the original endpoint") + " was checked"}
	}
	shown := DisplayURL(a.URL)
	switch {
	case !a.EndpointMatches:
		return Verdict{Outcome: OutcomeInconclusive, Code: ReasonEndpointMismatch,
			Reason: "the re-run requested " + shown + ", not the original endpoint " + nonEmpty(DisplayURL(matchedAt), "(unknown)")}
	case !a.Responded:
		return Verdict{Outcome: OutcomeInconclusive, Code: ReasonUnreachable,
			Reason: "no HTTP response from " + shown}
	case a.Edge.State.Stops() || a.Edge.State == edgeprotect.RateLimited:
		return Verdict{Outcome: OutcomeInconclusive, Code: ReasonEdgeBlocked,
			Reason: shown + " answered " + strconv.Itoa(a.Status) + ": " + edgeLabel(a.Edge) +
				" stopped the request before it reached the service, so the check could not see the issue. " +
				"Allow the scanner at the edge, then retest"}
	case a.Status == 401 || a.Status == 403:
		return decideAccessDenied(a, shown, cls)
	case a.Status >= 300 && a.Status < 400 && !cls.Exposure && !redirectsToSamePath(a):
		return Verdict{Outcome: OutcomeInconclusive, Code: ReasonAuthChanged,
			Reason: shown + " answered " + strconv.Itoa(a.Status) + ": it redirects elsewhere" + redirectNote(a.Location) +
				" (a login or another page), so the check did not reach the tested page and proves nothing about the fix"}
	case a.Status == 407:
		return Verdict{Outcome: OutcomeInconclusive, Code: ReasonAuthChanged,
			Reason: shown + " answered " + strconv.Itoa(a.Status) + ": authentication is required now, so the check could not see the issue"}
	case a.Status == 429:
		return Verdict{Outcome: OutcomeInconclusive, Code: ReasonBlocked,
			Reason: shown + " answered " + strconv.Itoa(a.Status) + ": the request was blocked or rate limited"}
	case a.Status >= 500:
		return Verdict{Outcome: OutcomeInconclusive, Code: ReasonServerError,
			Reason: shown + " answered " + strconv.Itoa(a.Status) + ": a server error proves nothing about the fix"}
	}
	v := Verdict{Outcome: OutcomeConfirmedFixed, Code: ReasonNotMatched,
		Reason: shown + " answered " + strconv.Itoa(a.Status) + " and the check did not match"}
	if refusalMayBeBlock(a.Status, cls) {
		v.Weak = true
		v.Reason += weakNote
	}
	return v
}

// weakNote ends the reason of a weak confirmed fix.
const weakNote = ". The server refused the request, which a block can also do, so a person has to confirm the fix"

// refusalMayBeBlock: an unrecognized protection layer answers a refusal of its
// own choosing, so a 4xx is no proof by itself. The exception is an exposed
// page, file or panel answering 404 or 410: removing it is the fix.
func refusalMayBeBlock(status int, cls Class) bool {
	if status < 400 || status >= 500 {
		return false
	}
	return !cls.Exposure || (status != 404 && status != 410)
}

// redirectsToSamePath: the redirect keeps the request's own path (a switch of
// scheme or host, a trailing query). A redirect with no recorded target, or to
// another path, is not the endpoint's own answer.
func redirectsToSamePath(a Attempt) bool {
	from, err := url.Parse(strings.TrimSpace(a.URL))
	if err != nil || a.Location == "" {
		return false
	}
	to, err := from.Parse(strings.TrimSpace(a.Location))
	if err != nil {
		return false
	}
	return strings.TrimRight(to.EscapedPath(), "/") == strings.TrimRight(from.EscapedPath(), "/")
}

// redirectNote names the redirect target for a reason, without query values.
func redirectNote(loc string) string {
	if loc = strings.TrimSpace(loc); loc == "" {
		return ""
	}
	return " to " + DisplayURL(loc)
}

// edgeLabel names the edge that stopped a request.
func edgeLabel(v edgeprotect.Verdict) string {
	if v.Vendor == "" {
		return "an edge protection (CDN or WAF)"
	}
	return "the " + strings.ReplaceAll(v.Vendor, "_", " ") + " edge protection"
}

// decideAccessDenied settles an origin 401 or 403 (no edge marker). For an
// exposure class check (an exposed page, document or panel) the server now
// refusing the request is the fix, once it is seen twice: on two consecutive
// retests at least MinDenialGap apart, both answered by the origin. A
// protection layer without a marker answers the same way, so that fix is weak.
// For any other class a refusal says nothing about the weakness, because the
// check may simply have been refused before reaching the vulnerable code.
func decideAccessDenied(a Attempt, shown string, cls Class) Verdict {
	status := strconv.Itoa(a.Status)
	if !cls.Exposure {
		return Verdict{Outcome: OutcomeInconclusive, Code: ReasonAccessDenied,
			Reason: shown + " answered " + status + ": access denied: cannot confirm the fix"}
	}
	if cls.PriorAccessDenied {
		return Verdict{Outcome: OutcomeConfirmedFixed, Code: ReasonAccessDenied, Weak: true,
			Reason: shown + " answered " + status + ": access now denied by the server" + weakNote}
	}
	return Verdict{Outcome: OutcomeInconclusive, Code: ReasonAccessDenied,
		Reason: shown + " answered " + status + ": access denied by the server; the next retest confirms the fix if it is denied again"}
}
