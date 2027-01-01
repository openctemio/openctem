package ingest

// Match screen at ingest (docs/architecture/held-findings.md, "Held from the
// matched response").
//
// A scanner match whose HTTP evidence is an edge protection's challenge or
// block page, a 429/503 or a Retry-After answer, or a check that decides on
// response time, may be the target's answer rather than the application.
// Such a finding is kept with all its evidence and held (out of risk
// scores, SLA escalation, notifications and tickets) until it is checked.
//
// Two inputs, both only ever add a hold, never drop or close a finding:
//
//   - the producer's own screen: the CTIS verification hold a sensor puts
//     under extensions["io.openctem"].verification_hold;
//   - the platform's screen of the evidence the report carries, with the
//     same edge-protection signatures the sensors use (contract
//     edgeprotect). It does not depend on the sensor's version: a sensor
//     that predates its own screen, or a connector that imports another
//     scanner's results, is screened the same way.
//
// A finding above informational whose every HTTP answer refused the request
// (401, 403, 429, 503) is held too, whoever sent the refusal: nothing shows
// the product the check names answered at all.
//
// A human-reported finding (manual channel: pentest, bug bounty, a person's
// report) is never screened: a person decided it. A template whose subject
// is the edge itself (tags waf, cdn) is not held for an edge page, and a
// check whose subject is the refusal (response headers, a login or admin
// panel being there) is not held for one unless it names a CVE.

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/openctemio/contract/edgeprotect"
	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// screenEdgeSubjectTags mark checks that detect the edge protection itself:
// matching an edge page is their finding, not a block.
var screenEdgeSubjectTags = []string{"waf", "cdn"}

// screenRefusalSubjectTags mark checks whose answer is the refusal itself:
// what the response headers say, or that a login or admin panel is there.
// A check that names a CVE claims more than that and is not exempt.
var screenRefusalSubjectTags = []string{"headers", "security-headers", "panel", "login"}

// screenRefusalStatuses are the answers that refuse a request.
var screenRefusalStatuses = []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable}

// screenTimingTags mark checks that decide on response time.
var screenTimingTags = []string{"time-based", "timing", "time-delay"}

// matchScreen is the outcome of screening one reported finding.
type matchScreen struct {
	// Reasons are hold reason codes (vulnerability.HoldReasons), in order.
	Reasons []string
	// InvalidProducerHold: the finding carried a verification hold outside
	// the schema; it was ignored (the platform screen still ran).
	InvalidProducerHold bool
}

// screenMatch screens a reported finding.
func screenMatch(report *ctis.Report, f *ctis.Finding) matchScreen {
	var out matchScreen
	if f == nil || (report != nil && report.Metadata.Channel == ctis.ChannelManual) {
		return out
	}
	add := func(r string) {
		if vulnerability.IsHoldReason(r) && !slices.Contains(out.Reasons, r) {
			out.Reasons = append(out.Reasons, r)
		}
	}
	if h, ok, err := f.VerificationHold(); err != nil {
		out.InvalidProducerHold = true
	} else if ok {
		for _, r := range h.Reasons {
			add(r)
		}
	}
	tags := make([]string, 0, len(f.Tags))
	for _, t := range f.Tags {
		tags = append(tags, strings.ToLower(strings.TrimSpace(t)))
	}
	edgeSubject := anyTag(tags, screenEdgeSubjectTags)
	answers, refusals := 0, 0
	for i := range f.EvidenceItems {
		e := &f.EvidenceItems[i]
		if e.HTTP == nil || e.HTTP.Response == nil {
			continue
		}
		resp := e.HTTP.Response
		answers++
		if slices.Contains(screenRefusalStatuses, resp.Status) {
			refusals++
		}
		hdr := http.Header{}
		for _, kv := range resp.Headers {
			hdr.Add(kv.Name, kv.Value)
		}
		if resp.Status == http.StatusTooManyRequests || resp.Status == http.StatusServiceUnavailable || hdr.Get("Retry-After") != "" {
			add(vulnerability.HoldThrottledResponse)
		}
		if edgeSubject {
			continue
		}
		body := resp.Body
		if resp.BodyEncoding == ctis.BodyEncodingBase64 {
			// A binary body says nothing a block page would.
			body = ""
		}
		switch edgeprotect.Classify(resp.Status, hdr, "", []byte(body)).State {
		case edgeprotect.Challenged, edgeprotect.Blocked:
			add(vulnerability.HoldEdgeBlockPage)
		case edgeprotect.RateLimited:
			add(vulnerability.HoldThrottledResponse)
		}
	}
	// An edge page or a throttled answer already says why; the refusal rule
	// is for what those signatures do not know.
	if answers > 0 && refusals == answers && !refusalExempt(tags, f) &&
		!slices.Contains(out.Reasons, vulnerability.HoldEdgeBlockPage) &&
		!slices.Contains(out.Reasons, vulnerability.HoldThrottledResponse) {
		add(vulnerability.HoldRefusedResponse)
	}
	if anyTag(tags, screenTimingTags) {
		add(vulnerability.HoldTimingBased)
	}
	slices.SortFunc(out.Reasons, func(a, b string) int {
		return slices.Index(vulnerability.HoldReasons, a) - slices.Index(vulnerability.HoldReasons, b)
	})
	return out
}

// refusalExempt reports a finding a refusal does not put in doubt: an
// informational one, and a check whose subject is the edge or, without a
// CVE, the refusal.
func refusalExempt(tags []string, f *ctis.Finding) bool {
	if f.Severity == ctis.SeverityInfo || anyTag(tags, screenEdgeSubjectTags) {
		return true
	}
	return !namesCVE(f) && anyTag(tags, screenRefusalSubjectTags)
}

func anyTag(tags, want []string) bool {
	for _, t := range tags {
		if slices.Contains(want, t) {
			return true
		}
	}
	return false
}

// applyMatchScreen holds f for the screen's reasons of the reported
// finding (a verified finding is never held, vulnerability.Finding.Hold).
func (p *FindingProcessor) applyMatchScreen(f *vulnerability.Finding, report *ctis.Report, reported *ctis.Finding) {
	s := screenMatch(report, reported)
	if s.InvalidProducerHold {
		p.logger.Warn("ingest: a finding's verification hold is outside the schema; ignored, the platform screen still applies",
			"rule_id", reported.RuleID)
	}
	if len(s.Reasons) > 0 {
		f.Hold(s.Reasons...)
	}
}

// screenHeld returns the created findings the match screen held (any reason
// but a throttled run's, which held.go announces itself).
func screenHeld(created []*vulnerability.Finding) []vulnerability.HeldFinding {
	var out []vulnerability.HeldFinding
	for _, f := range created {
		if !f.IsHeld() {
			continue
		}
		if r := f.HoldReasons(); len(r) == 1 && r[0] == vulnerability.HoldTargetThrottled {
			continue
		}
		out = append(out, vulnerability.HeldFinding{ID: f.ID(), Severity: f.Severity().String()})
	}
	return out
}

// screenNoticeReason is the notice's reason for findings the match screen
// held (its metadata names the screen, not one code: a finding may carry several).
const screenNoticeReason = "matched_response"

// screenNoticeKey carries, through the ingest of one command's report, the
// notice about critical findings the match screen held.
type screenNoticeKey struct{}

// screenNotice sends that notice (at most one per command, shared with the
// throttled-run notice).
type screenNotice func(ctx context.Context, tenantID shared.ID, held []vulnerability.HeldFinding)

// noticeScreenHeld sends the held-critical notice for created findings the
// match screen held, when the report belongs to a command.
func noticeScreenHeld(ctx context.Context, tenantID shared.ID, created []*vulnerability.Finding) {
	send, ok := ctx.Value(screenNoticeKey{}).(screenNotice)
	if !ok {
		return
	}
	if held := screenHeld(created); len(held) > 0 {
		send(ctx, tenantID, held)
	}
}
