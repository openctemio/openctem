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
	"github.com/openctemio/openctem/server/internal/app/confirmedrepo"
	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The details of a finding for connected AI applications: description, place,
// evidence, comments and history, only through findingsAsSeen and only when the call names them
// (docs/specs/mcp-finding-details.md).

// mcpDetailsReader builds the details of findings the person may read.
type mcpDetailsReader interface {
	Read(ctx context.Context, findings []*vulnerability.Finding, parts []findingdetails.Part, connection shared.ID, sources findingdetails.Sources) (map[shared.ID]findingdetails.Details, error)
	CommentText(ctx context.Context, f *vulnerability.Finding, comment, connection shared.ID) (text string, author shared.ID, suspicious bool, err error)
}

// defaultDetailsPerHour is how many findings a person may read with details in
// an hour when the settings name no number.
const defaultDetailsPerHour = 3600

// Reasons why no part is answered, besides those of mcpoauthapp.DetailsAccess.
const (
	detailsReasonAPIKey      = "api_key"
	detailsReasonNotShared   = string(findingdetails.ReasonNotShared)
	detailsReasonUnavailable = mcpErrUnavailable
	// detailsReasonTooMany: over the limit of findings read with details.
	detailsReasonTooMany = "too_many_reads"
)

// mcpToolPentestFinding reads a pentest finding with its own rights and rules.
const mcpToolPentestFinding = "get_pentest_finding"

// mcpConfirmedRepositories names the repositories the organization confirmed
// and the caller may see (*confirmedrepo.Service).
type mcpConfirmedRepositories interface {
	Confirmed(ctx context.Context, tenantID shared.ID, names map[shared.ID]string) (map[shared.ID]confirmedrepo.Repository, error)
}

// SetConfirmedRepositories lets code_access say where the code can be read.
// Without it every repository of a finding stays a claim.
func (h *MCPHandler) SetConfirmedRepositories(r mcpConfirmedRepositories) { h.repositories = r }

// SetFindingDetails lets findingsAsSeen answer details, at most perHour
// findings for each person; 0 is the default. Without a reader no details are
// answered.
func (h *MCPHandler) SetFindingDetails(r mcpDetailsReader, perHour int) {
	if perHour <= 0 {
		perHour = defaultDetailsPerHour
	}
	h.details = r
	if h.readMarks == nil {
		h.readMarks = newMemoryReadMarks()
	}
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
}

// add counts one. It returns 0, or over the limit the seconds until the hour
// ends; last is true for the one that reaches the limit, once an hour.
func (w *hourWindow) add(key string, now time.Time) (wait int, last bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	c, ok := w.open[key]
	if !ok || !now.Before(c.ends) {
		// The hours that ended go when a new one begins, so the map stays small.
		maps.DeleteFunc(w.open, func(_ string, c windowCount) bool { return !now.Before(c.ends) })
		c = windowCount{ends: now.Add(time.Hour)}
	}
	if c.n >= w.limit {
		return max(1, int(math.Ceil(c.ends.Sub(now).Seconds()))), false
	}
	c.n++
	w.open[key] = c
	return 0, c.n == w.limit
}

// left is how many more add lets through now.
func (w *hourWindow) left(key string, now time.Time) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	if c, ok := w.open[key]; ok && now.Before(c.ends) {
		return w.limit - c.n
	}
	return w.limit
}

// mcpLimitedError is a call over a limit.
type mcpLimitedError struct{ seconds int }

func (e mcpLimitedError) Error() string {
	return fmt.Sprintf("too many findings read with details; try again in %d seconds, or call without description, location and evidence", e.seconds)
}

// detailsRefusal is why this call gets no details of f, "" when it gets them.
func (h *MCPHandler) detailsRefusal(ctx context.Context, f *vulnerability.Finding) string {
	if reason := h.noDetails(ctx); reason != "" {
		return reason
	}
	if !findingdetails.Shared(f) {
		return detailsReasonNotShared
	}
	return ""
}

// noDetails is why this call gets no details of any finding, "" when it gets
// those of the findings that are shared.
func (h *MCPHandler) noDetails(ctx context.Context) string {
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

func addOnce(to *[]string, v string) {
	if !slices.Contains(*to, v) {
		*to = append(*to, v)
	}
}

// add notes one finding. The parts of several are named once.
func (n *detailsNote) add(id shared.ID, d findingdetails.Details) {
	if n == nil {
		return
	}
	sent := d.Sent()
	for _, v := range sent {
		addOnce(&n.sent, v)
	}
	if len(sent) > 0 {
		addOnce(&n.findings, id.String())
	}
	for _, v := range d.Suspicious {
		addOnce(&n.suspicious, v)
	}
	for _, l := range d.LeftOut {
		addOnce(&n.leftOut, l.Part+":"+string(l.Reason))
	}
}

// addText notes a text about a finding that is not one of its parts: that it
// went, or with a refusal why not.
func (n *detailsNote) addText(id shared.ID, name, refusal string, suspicious bool) {
	if n == nil {
		return
	}
	if refusal != "" {
		addOnce(&n.leftOut, name+":"+refusal)
		return
	}
	addOnce(&n.sent, name)
	addOnce(&n.findings, id.String())
	if suspicious {
		addOnce(&n.suspicious, name)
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
	wait, last := h.detailsReads.add(detailsKey(ctx), time.Now())
	if n := detailsNoteFrom(ctx); last && n != nil {
		n.limitReached = true
	}
	return wait
}

// detailsLeft is how many findings the person may still read with details in
// this hour. Only countDetails decides; this spares reading what cannot go.
func (h *MCPHandler) detailsLeft(ctx context.Context) int {
	return h.detailsReads.left(detailsKey(ctx), time.Now())
}

func detailsKey(ctx context.Context) string {
	p := middleware.GetMCPPrincipal(ctx)
	return p.TenantID + "/" + p.UserID
}

// auditDetailsLimit records that the person read as many findings as allowed
// in the hour. It comes with the last one that went and not with the first
// refusal, so a connection that stops exactly there is seen too, and once an
// hour, so that it is found among thousands of reads.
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
		Result:       auditdom.ResultSuccess,
		Severity:     auditdom.SeverityMedium,
		Message:      "Limit of findings read with details in an hour reached",
		Metadata:     map[string]any{"findings_per_hour": h.detailsReads.limit},
	}
	oauthAuditMetadata(r, event.Metadata)
	auditapp.RecordOrWarn(r.Context(), h.logger, h.audit, mcpAuditContext(r, tenantID), event)
}
