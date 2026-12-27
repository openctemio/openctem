package handler

import (
	"context"
	"fmt"
	"maps"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The details of a finding for connected AI applications: description, place
// and evidence, only through findingsAsSeen and only when the call names them
// (docs/specs/mcp-finding-details.md).

// mcpDetailsReader builds the details of findings the person may read.
type mcpDetailsReader interface {
	Read(ctx context.Context, findings []*vulnerability.Finding, parts []findingdetails.Part) (map[shared.ID]findingdetails.Details, error)
}

// defaultDetailsPerHour is how many findings a person may read with details in
// an hour when the settings name no number.
const defaultDetailsPerHour = 3600

// Reasons why no part is answered, besides those of mcpoauthapp.DetailsAccess.
const (
	detailsReasonAPIKey      = "api_key"
	detailsReasonNotShared   = string(findingdetails.ReasonNotShared)
	detailsReasonUnavailable = mcpErrUnavailable
	// detailsReasonNotSent: comments and history, for every connection.
	detailsReasonNotSent = "not_sent"
	// detailsReasonTooMany: over the limit of findings read with details.
	detailsReasonTooMany = "too_many_reads"
)

// mcpToolPentestFinding reads a pentest finding with its own rights and rules.
const mcpToolPentestFinding = "get_pentest_finding"

// SetFindingDetails lets findingsAsSeen answer details, at most perHour
// findings for each person; 0 is the default. Without a reader no details are
// answered.
func (h *MCPHandler) SetFindingDetails(r mcpDetailsReader, perHour int) {
	if perHour <= 0 {
		perHour = defaultDetailsPerHour
	}
	h.details = r
	h.detailsReads = &hourWindow{limit: perHour, open: map[string]windowCount{}}
}

// hourWindow counts for each key at most limit in an hour, which begins with
// the first one counted.
type hourWindow struct {
	mu    sync.Mutex
	limit int
	open  map[string]windowCount
}

type windowCount struct {
	ends time.Time
	n    int
	over bool // add refused already in this hour
}

// add counts one. It returns 0, or over the limit the seconds until the hour
// ends; first is true for the first refusal of the hour only.
func (w *hourWindow) add(key string, now time.Time) (wait int, first bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	c, ok := w.open[key]
	if !ok || !now.Before(c.ends) {
		// The hours that ended go when a new one begins, so the map stays small.
		maps.DeleteFunc(w.open, func(_ string, c windowCount) bool { return !now.Before(c.ends) })
		c = windowCount{ends: now.Add(time.Hour)}
	}
	if c.n >= w.limit {
		first = !c.over
		c.over = true
		w.open[key] = c
		return max(1, int(math.Ceil(c.ends.Sub(now).Seconds()))), first
	}
	c.n++
	w.open[key] = c
	return 0, false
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

// detailsNote collects, for the audit entry of a call, which parts went and
// which did not. It never holds a text.
type detailsNote struct {
	sent, leftOut, suspicious, findings []string
	// limitReached: the person reached the limit of the hour with this call.
	limitReached bool
}

type detailsNoteKey struct{}

func withDetailsNote(ctx context.Context) (context.Context, *detailsNote) {
	n := &detailsNote{}
	return context.WithValue(ctx, detailsNoteKey{}, n), n
}

func detailsNoteFrom(ctx context.Context) *detailsNote {
	n, _ := ctx.Value(detailsNoteKey{}).(*detailsNote)
	return n
}

// add notes one finding. The parts of several are named once.
func (n *detailsNote) add(id shared.ID, d findingdetails.Details) {
	if n == nil {
		return
	}
	once := func(to *[]string, v string) {
		if !slices.Contains(*to, v) {
			*to = append(*to, v)
		}
	}
	sent := d.Sent()
	for _, v := range sent {
		once(&n.sent, v)
	}
	if len(sent) > 0 {
		once(&n.findings, id.String())
	}
	for _, v := range d.Suspicious {
		once(&n.suspicious, v)
	}
	for _, l := range d.LeftOut {
		once(&n.leftOut, l.Part+":"+string(l.Reason))
	}
}

// pairs are the metadata of the audit entry; none when no details were asked for.
func (n *detailsNote) pairs() []string {
	var out []string
	for _, kv := range []struct {
		key    string
		values []string
	}{{"details_sent", n.sent}, {"details_left_out", n.leftOut}, {"details_suspicious", n.suspicious}, {"details_findings", n.findings}} {
		if len(kv.values) > 0 {
			out = append(out, kv.key, strings.Join(kv.values, ","))
		}
	}
	return out
}

// countDetails is the one place that counts a finding read with details, for
// the person in the organization, whatever tool or connection reads it. It
// returns 0, or over the limit the seconds to wait. Reading the same finding
// again counts again.
func (h *MCPHandler) countDetails(ctx context.Context, _ shared.ID) int {
	p := middleware.GetMCPPrincipal(ctx)
	wait, first := h.detailsReads.add(p.TenantID+"/"+p.UserID, time.Now())
	if n := detailsNoteFrom(ctx); first && n != nil {
		n.limitReached = true
	}
	return wait
}

// auditDetailsLimit records that the person reached the limit of the hour. It
// is an entry of its own, once an hour, so that it is found among thousands of
// reads.
func (h *MCPHandler) auditDetailsLimit(r *http.Request, tenantID string, n *detailsNote) {
	p := middleware.GetMCPPrincipal(r.Context())
	if h.audit == nil || !n.limitReached || p == nil {
		return
	}
	event := auditapp.AuditEvent{
		Action:       auditdom.ActionMCPDetailsLimitReached,
		ResourceType: auditdom.ResourceTypeMCPGrant,
		ResourceID:   p.GrantID,
		ResourceName: p.ClientName,
		Result:       auditdom.ResultDenied,
		Severity:     auditdom.SeverityMedium,
		Message:      "Limit of findings read with details in an hour reached",
		Metadata:     map[string]any{"limit": h.detailsReads.limit},
	}
	oauthAuditMetadata(r, event.Metadata)
	auditapp.RecordOrWarn(r.Context(), h.logger, h.audit, mcpAuditContext(r, tenantID), event)
}
