package handler

// changes of my_work: what happened on the person's findings since a moment
// (docs/specs/agent-read.md, "Changes").

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// mcpChangeReader reads the changes on the findings related to a person
// (*postgres.FindingActivityRepository). It checks no right to a finding.
type mcpChangeReader interface {
	ChangesSince(ctx context.Context, q vulnerability.ChangesQuery) (vulnerability.FindingChanges, error)
}

const (
	// changeScan and changeLimit bound one read; changeFindings one answer.
	changeScan     = 20000
	changeLimit    = 500
	changeFindings = maxSeenFindings
	// changeSettle is how long a change may still be on its way into the
	// database: one that is written later than a newer one must not be missed.
	changeSettle = 5 * time.Second
)

type changedFindingDTO struct {
	FindingID    string    `json:"finding_id"`
	DisplayTitle string    `json:"display_title"`
	Severity     string    `json:"severity"`
	Status       string    `json:"status"`
	ChangedAt    time.Time `json:"changed_at"`
	// What are the kinds of change, only where the history may be read.
	What       []string `json:"what,omitempty"`
	ConsoleURL string   `json:"console_url,omitempty"`
}

// changesCursor is a place as the application sends it back to changesAfter.
func changesCursor(p vulnerability.ChangePlace) string {
	return p.At.UTC().Format(time.RFC3339Nano) + "_" + p.ID.String()
}

func (a myWorkArgs) changesAfter(since, now time.Time) (vulnerability.ChangePlace, error) {
	if a.ChangesAfter == "" {
		return vulnerability.ChangePlace{At: since}, nil
	}
	bad := toolInputError{"changes_after must be the changes_cursor of an earlier answer"}
	at, id, ok := strings.Cut(a.ChangesAfter, "_")
	if !ok {
		return vulnerability.ChangePlace{}, bad
	}
	var p vulnerability.ChangePlace
	var err error
	if p.At, err = time.Parse(time.RFC3339Nano, at); err != nil {
		return p, bad
	}
	if p.ID, err = shared.IDFromString(id); err != nil {
		return p, bad
	}
	if oldest := now.Add(-myWorkSinceMax); p.At.Before(oldest) {
		return vulnerability.ChangePlace{At: oldest}, nil
	}
	return p, nil
}

// workChanges adds the findings that changed, each once and in the order of
// its first change. A finding goes through findingsAsSeen, so one the person
// may not open, or that is kept away from AI applications, is not there.
func (h *MCPHandler) workChanges(ctx context.Context, tenantID, user string, after vulnerability.ChangePlace, now time.Time, out *myWorkAnswer) error {
	if !middleware.HasPermission(ctx, string(permission.FindingsRead)) {
		out.leaveOut(ctx, string(permission.FindingsRead), "changes")
		return nil
	}
	if h.work.Changes == nil {
		return nil
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return toolInputError{msgInvalidTenant}
	}
	uid, err := shared.IDFromString(user)
	if err != nil {
		return errMCPNotFound
	}
	list, err := h.work.Changes.ChangesSince(ctx, vulnerability.ChangesQuery{TenantID: tid, UserID: uid, After: after, Before: now.Add(-changeSettle),
		Types: findingdetails.ChangeTypes(), Scan: changeScan, Limit: changeLimit})
	if err != nil {
		return err
	}
	got := gatherChanges(list, changeFindings)
	seen, later, err := h.findingsAsSeen(ctx, tenantID, got.ids, findingAsk{})
	if err != nil {
		return err
	}
	if len(later) > 0 { // what does not fit comes with the next cursor
		// The first shown finding always fits, so this goes on. Counting later
		// would not do: findings the person may not see are not in it.
		got = gatherChanges(list, slices.Index(got.ids, later[0]))
	}
	names := map[string]string{}
	shown := make([]*changedFindingDTO, 0, len(seen))
	for _, id := range got.ids {
		s, ok := seen[id]
		if !ok {
			continue
		}
		row, f := got.rows[id], s.finding
		row.DisplayTitle = shownDisplayTitle(f, h.findingAssetName(ctx, tenantID, f, names), h.wholeAddresses(ctx, f))
		row.Severity, row.Status = string(f.Severity()), string(f.Status())
		row.ConsoleURL = h.findingURL(ctx, tenantID, id.String())
		if s.refusal != "" {
			row.What = nil
		}
		shown = append(shown, row)
	}
	out.data["changes"] = shown
	out.meta["changes_cursor"] = changesCursor(got.end)
	out.meta["changes_more"] = got.more
	return nil
}

// gathered are changes put together by finding, up to end.
type gathered struct {
	ids  []shared.ID // in the order of the first change of each
	rows map[shared.ID]*changedFindingDTO
	end  vulnerability.ChangePlace
	more bool
}

// gatherChanges stops before the finding that would be one too many, so that
// the next call goes on with its first change.
func gatherChanges(list vulnerability.FindingChanges, limit int) gathered {
	g := gathered{rows: map[shared.ID]*changedFindingDTO{}, end: list.End, more: list.More}
	var last vulnerability.ChangePlace
	for _, c := range list.Changes {
		row := g.rows[c.FindingID]
		if row == nil {
			if len(g.ids) == limit {
				g.end, g.more = last, true
				return g
			}
			row = &changedFindingDTO{FindingID: c.FindingID.String()}
			g.rows[c.FindingID], g.ids = row, append(g.ids, c.FindingID)
		}
		row.ChangedAt, last = c.At, c.ChangePlace
		if !slices.Contains(row.What, string(c.Type)) {
			row.What = append(row.What, string(c.Type))
		}
	}
	return g
}
