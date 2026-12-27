package handler

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/time/rate"

	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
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
	// detailsReasonTooMany: over the limit of findings read with details.
	detailsReasonTooMany = "too_many_reads"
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

// detailsNote collects, for the audit entry of a call, which parts went and
// which did not. It never holds a text.
type detailsNote struct{ sent, leftOut, suspicious, findings []string }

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

// countDetails counts one finding read with details. It returns 0, or over a
// limit the seconds to wait.
func (h *MCPHandler) countDetails(p *mcpoauthapp.Principal) int {
	now := time.Now()
	if ok, wait := h.detailsPerHour.allow(p.TenantID+"/"+p.GrantID, now); !ok {
		return max(wait, 1)
	}
	if ok, wait := h.detailsPerDay.allow(p.TenantID+"/"+p.UserID, now); !ok {
		return max(wait, 1)
	}
	return 0
}
