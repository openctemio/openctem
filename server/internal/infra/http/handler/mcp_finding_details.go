package handler

import (
	"context"
	"fmt"
	"strings"
	"time"

	"golang.org/x/time/rate"

	findingapp "github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The details of a finding for connected AI applications: description, place
// and evidence, only through get_finding and only when the call names them
// (docs/specs/mcp-finding-details.md).

// mcpDetailsReader builds the details of a finding the person may read.
type mcpDetailsReader interface {
	Read(ctx context.Context, f *vulnerability.Finding, parts []findingdetails.Part) (findingdetails.Details, error)
}

// Limits of findings read with details, when the settings name none.
const (
	defaultDetailsPerHour = 60
	defaultDetailsPerDay  = 300
)

// Reasons why no part is answered, besides those of mcpoauthapp.DetailsAccess.
const (
	detailsReasonAPIKey      = "api_key"
	detailsReasonNotShared   = string(findingdetails.ReasonNotShared)
	detailsReasonUnavailable = mcpErrUnavailable
	// detailsReasonNotSent: comments and history, for every connection.
	detailsReasonNotSent = "not_sent"
)

// mcpToolPentestFinding reads a pentest finding with its own rights and rules.
const mcpToolPentestFinding = "get_pentest_finding"

// SetFindingDetails lets get_finding answer details. perHour counts for a
// connection, perDay for a person; 0 is the default. Without a reader no
// details are answered.
func (h *MCPHandler) SetFindingDetails(r mcpDetailsReader, perHour, perDay int) {
	limit := func(n, def int, per time.Duration) *tenantRateLimiter {
		if n <= 0 {
			n = def
		}
		return &tenantRateLimiter{limiters: map[string]*rate.Limiter{}, every: rate.Limit(float64(n) / per.Seconds()), burst: n}
	}
	h.details = r
	h.detailsPerHour = limit(perHour, defaultDetailsPerHour, time.Hour)
	h.detailsPerDay = limit(perDay, defaultDetailsPerDay, 24*time.Hour)
}

// mcpLimitedError is a call over a limit.
type mcpLimitedError struct{ seconds int }

func (e mcpLimitedError) Error() string {
	return fmt.Sprintf("too many findings read with details; try again in %d seconds, or call without description, location and evidence", e.seconds)
}

// detailsRefusal is why this call gets no details of f, "" when it gets them.
func (h *MCPHandler) detailsRefusal(ctx context.Context, f *vulnerability.Finding) string {
	p := middleware.GetMCPPrincipal(ctx)
	switch {
	case !middleware.IsDelegatedCredential(ctx):
		// The assistant of the console: its answers go to a model connection
		// that has its own switch and masking.
		return string(mcpoauthapp.DetailsOff)
	case p == nil:
		return detailsReasonAPIKey
	case h.details == nil || p.Details == "":
		return string(mcpoauthapp.DetailsOff)
	case p.Details != mcpoauthapp.DetailsAllowed:
		return string(p.Details)
	case !findingdetails.Shared(f):
		return detailsReasonNotShared
	}
	return ""
}

// withDetails completes out, the result of get_finding: whether details can be
// had, those that were asked for, and what did not come. f was read with the
// person's scope and passed the campaign rules. never are the names asked for
// that no connection gets.
func (h *MCPHandler) withDetails(ctx context.Context, f *vulnerability.Finding, parts []findingdetails.Part, never []string, out map[string]any) (map[string]any, error) {
	refusal := h.detailsRefusal(ctx, f)
	out["details_available"] = refusal == ""
	if refusal != "" {
		out["details_reason"] = refusal
	}
	if refusal == detailsReasonNotShared && f.Source() == vulnerability.FindingSourcePentest {
		out["details_tool"] = mcpToolPentestFinding
	}
	d, err := h.readDetails(ctx, f, parts, refusal)
	if err != nil {
		return nil, err
	}
	left := d.LeftOut
	for _, name := range never {
		left = append(left, findingdetails.LeftOut{Part: name, Reason: detailsReasonNotSent})
	}
	if len(left) > 0 {
		out["left_out"] = left
	}
	if len(d.Suspicious) > 0 {
		out["suspicious"] = d.Suspicious
	}
	if data, ok := out["untrusted_data"].(map[string]any); ok && len(d.Sent()) > 0 {
		data["details"] = guardDetails(d)
	}
	return out, nil
}

// readDetails reads the parts of f, or leaves all of them out for the reason
// given.
func (h *MCPHandler) readDetails(ctx context.Context, f *vulnerability.Finding, parts []findingdetails.Part, refusal string) (findingdetails.Details, error) {
	if len(parts) == 0 {
		return findingdetails.Details{}, nil
	}
	note := detailsNoteFrom(ctx)
	leaveAll := func(reason string) findingdetails.Details {
		d := findingdetails.Details{}
		for _, p := range parts {
			d.LeftOut = append(d.LeftOut, findingdetails.LeftOut{Part: string(p), Reason: findingdetails.Reason(reason)})
		}
		note.set(d)
		return d
	}
	if refusal != "" {
		return leaveAll(refusal), nil
	}
	if err := h.countDetails(middleware.GetMCPPrincipal(ctx)); err != nil {
		return findingdetails.Details{}, err
	}
	d, err := h.details.Read(ctx, f, parts)
	if err != nil {
		h.logger.Error("mcp: details of a finding", "finding_id", f.ID().String(), "error", err)
		return leaveAll(detailsReasonUnavailable), nil
	}
	note.set(d)
	return d, nil
}

// withoutTypedReason takes the words a person typed for a priority out of an
// explanation when the caller gets no details of f: the answer then says that
// a person set it, not why.
func (h *MCPHandler) withoutTypedReason(ctx context.Context, f *vulnerability.Finding, exp *findingapp.PriorityExplanation) *findingapp.PriorityExplanation {
	if exp == nil || exp.Override == nil || !middleware.IsDelegatedCredential(ctx) || h.detailsRefusal(ctx, f) == "" {
		return exp
	}
	out := *exp
	out.Reason, out.StoredReason = typedReasonHeld, typedReasonHeld
	return &out
}

const typedReasonHeld = "set by a person; the reason is not shared with this application"

// detailsNote collects, for the audit entry of a call, which parts went and
// which did not. It never holds a text.
type detailsNote struct{ sent, leftOut, suspicious []string }

type detailsNoteKey struct{}

func withDetailsNote(ctx context.Context) (context.Context, *detailsNote) {
	n := &detailsNote{}
	return context.WithValue(ctx, detailsNoteKey{}, n), n
}

func detailsNoteFrom(ctx context.Context) *detailsNote {
	n, _ := ctx.Value(detailsNoteKey{}).(*detailsNote)
	return n
}

func (n *detailsNote) set(d findingdetails.Details) {
	if n == nil {
		return
	}
	n.sent, n.suspicious = d.Sent(), d.Suspicious
	for _, l := range d.LeftOut {
		n.leftOut = append(n.leftOut, l.Part+":"+string(l.Reason))
	}
}

// pairs are the metadata of the audit entry; none when no details were asked for.
func (n *detailsNote) pairs() []string {
	var out []string
	for _, kv := range []struct {
		key    string
		values []string
	}{{"details_sent", n.sent}, {"details_left_out", n.leftOut}, {"details_suspicious", n.suspicious}} {
		if len(kv.values) > 0 {
			out = append(out, kv.key, strings.Join(kv.values, ","))
		}
	}
	return out
}

func (h *MCPHandler) countDetails(p *mcpoauthapp.Principal) error {
	now := time.Now()
	if ok, wait := h.detailsPerHour.allow(p.TenantID+"/"+p.GrantID, now); !ok {
		return mcpLimitedError{wait}
	}
	if ok, wait := h.detailsPerDay.allow(p.TenantID+"/"+p.UserID, now); !ok {
		return mcpLimitedError{wait}
	}
	return nil
}

// guardDetails runs every text through the guard with the long cap: the
// short one of an unknown field would cut a request in the middle. The
// builder has its own, smaller limits.
func guardDetails(d findingdetails.Details) findingdetails.Details {
	g := func(s *string) { *s = strings.TrimRight(guardString(*s, mcpMaxLongRunes), " ") }
	g(&d.Description)
	g(&d.Advice)
	g(&d.ClosingNote)
	if d.Location != nil {
		l := *d.Location
		g(&l.Address)
		g(&l.File)
		d.Location = &l
	}
	if d.Evidence != nil {
		e := *d.Evidence
		for _, s := range []*string{&e.Request, &e.Response, &e.Output, &e.Package, &e.Code} {
			g(s)
		}
		d.Evidence = &e
	}
	return d
}
