package webendpoint

// An endpoint a finding proves (docs/architecture/web-surface.md, "Endpoints
// a finding proves"): a scanner that requested a path and matched its answer
// has shown that the path exists, even when no crawl listed it. Without the
// endpoint, the path tree counted the finding under a folder of 0 endpoints.
//
// Security: the URL is the sensor's (untrusted) input.
//   - the platform sets the source (dast); the report never chooses it, so
//     no producer can make a finding's URL read as crawled or guessed;
//   - a URL that carries a test payload is refused: a finding about a
//     parameter (the request fuzzed it), a dot segment (raw or encoded), an
//     encoded slash or percent sign, or a character that only a payload
//     puts in a path (quotes, brackets, angle brackets, white space,
//     semicolons, back slashes);
//   - an answer that says the path does not exist (404, 410, any other 4xx
//     but 401 and 403, a 5xx) proves nothing and is refused;
//   - the query is dropped: no parameter value and no parameter name is
//     stored, only the method and the path template (Observe);
//   - static files are refused like any static endpoint;
//   - an endpoint the origin already lists is never changed by a finding
//     (FromFinding), and a finding's endpoint raises no change event or
//     alert of its own: the finding already does.

import (
	"errors"
	"net/url"
	"strings"

	"github.com/openctemio/ctis/v2"
	"github.com/openctemio/ctis/v2/weburl"
)

// SourceDAST is the source of an endpoint a finding proves.
const SourceDAST = string(ctis.EndpointSourceDAST)

// Refusal reasons of a finding URL that proves no endpoint.
var (
	// ErrPayload: the URL carries a test payload, or the finding is about a
	// parameter the scan sent values to.
	ErrPayload = errors.New("finding URL carries a test payload")
	// ErrNotProven: the answer says the path does not exist or failed.
	ErrNotProven = errors.New("finding answer does not prove the path")
)

// FindingURL is the web location of one finding as the platform reads it.
type FindingURL struct {
	// URL is the finding's absolute http(s) URL.
	URL string
	// Method is the request method ("" when the finding does not say).
	Method string
	// StatusCode is the answer's status (0 when the finding does not say).
	StatusCode int
	// Parameter is true when the finding is about a parameter: the scan
	// sent test values to it.
	Parameter bool
}

// ObserveFinding is the endpoint a finding's URL proves, normalised like any
// endpoint, with the source set by the platform. The observation is
// FromFinding: it adds the endpoint when the origin does not list it and
// never changes a listed one.
func ObserveFinding(f FindingURL) (Observation, error) {
	if f.Parameter {
		return Observation{}, ErrPayload
	}
	if !provesPath(f.StatusCode) {
		return Observation{}, ErrNotProven
	}
	raw := strings.TrimSpace(f.URL)
	lower := strings.ToLower(raw)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return Observation{}, ErrInvalid
	}
	u, err := url.Parse(raw)
	if err != nil {
		return Observation{}, ErrInvalid
	}
	if PayloadPath(u.EscapedPath()) {
		return Observation{}, ErrPayload
	}
	w, err := weburl.Parse(raw)
	if err != nil {
		return Observation{}, ErrInvalid
	}
	obs, err := Observe(ctis.Endpoint{Origin: w.Origin(), Path: w.Path, Method: f.Method, StatusCode: f.StatusCode})
	if err != nil {
		return Observation{}, err
	}
	if IsStatic(&Endpoint{PathTemplate: obs.PathTemplate}) {
		return Observation{}, ErrStatic
	}
	obs.Sources = []string{SourceDAST}
	obs.Params = nil
	obs.Labels = platformLabels(obs.PathTemplate, nil)
	obs.FromFinding = true
	return obs, nil
}

// provesPath reports whether an answer shows the path exists: unknown (the
// finding matched), 2xx, 3xx, 401 or 403.
func provesPath(status int) bool {
	switch {
	case status == 0, status >= 200 && status <= 399, status == 401, status == 403:
		return true
	}
	return false
}

// PayloadPath reports whether an escaped URL path carries something only a
// test payload puts there: a dot segment (raw or encoded), an encoded slash
// or percent sign, a malformed escape, or a character outside the plain path
// set (letters, digits, any non-ASCII letter, and - . _ ~ ! $ & * + , = : @).
func PayloadPath(escaped string) bool {
	for _, seg := range strings.Split(escaped, "/") {
		dec, err := url.PathUnescape(seg)
		if err != nil || dec == "." || dec == ".." {
			return true
		}
		for i := 0; i < len(dec); i++ {
			if !plainPathByte(dec[i]) {
				return true
			}
		}
	}
	return false
}

func plainPathByte(c byte) bool {
	switch {
	case c >= 0x80, c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("-._~!$&*+,=:@", c) >= 0
}
