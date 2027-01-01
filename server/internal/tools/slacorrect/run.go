package slacorrect

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Options select what a run does.
type Options struct {
	// Bug names the platform fault (required).
	Bug    string
	Tenant *shared.ID // nil: every organization
	Apply  bool
	// UndoPath is the undo file an apply creates and writes first.
	UndoPath string
	// RevertPath is the undo file of an applied run to put back.
	RevertPath string
	// Expect is the number of findings an apply must find to correct.
	Expect int
	// Before overrides the fault's cut-off of history rows.
	Before time.Time
	// BatchSize is the page size (0: DefaultBatchSize).
	BatchSize int
}

// DefaultBatchSize is the number of findings read and written at a time.
const DefaultBatchSize = 500

var (
	errUnknownBug  = errors.New("-bug: not a known platform fault")
	errNeedsUndo   = errors.New("-apply needs -undo <file>: the current deadlines are written there first")
	errNeedsExpect = errors.New("-apply needs -expect <n>: the number of findings the dry run counted")
)

// errExpect refuses an apply whose findings are not the ones previewed.
var errExpect = errors.New("the number of findings to correct is not -expect; nothing was changed, run the dry run again")

func (o Options) validate() error {
	if _, ok := faults[o.Bug]; !ok {
		return fmt.Errorf("%w (known: %s)", errUnknownBug, bugNames())
	}
	if o.RevertPath != "" || !o.Apply {
		return nil
	}
	if o.UndoPath == "" {
		return errNeedsUndo
	}
	if o.Expect < 0 {
		return errNeedsExpect
	}
	return nil
}

// TenantReport is one organization's counts. It holds no finding content.
type TenantReport struct {
	TenantID string `json:"tenant_id"`
	// Matched is the findings whose history carries the fault's entry.
	Matched int `json:"matched"`
	// Correct is those that are corrected; Open and Closed split them.
	Correct int `json:"correct"`
	Open    int `json:"open"`
	Closed  int `json:"closed"`
	// OverdueBefore and OverdueAfter count the open ones past their date.
	OverdueBefore int `json:"overdue_before"`
	OverdueAfter  int `json:"overdue_after"`
	// LateBefore and LateAfter count the closed ones recorded as missed.
	LateBefore int `json:"closed_late_before"`
	LateAfter  int `json:"closed_late_after"`
	// MinDays and MaxDays are the smallest and largest move, in whole days.
	MinDays int `json:"min_days"`
	MaxDays int `json:"max_days"`
	// Skipped counts the matched findings left alone, per reason.
	Skipped map[string]int `json:"skipped,omitempty"`
	// Applied is the deadlines written.
	Applied int `json:"applied"`
}

// Report is what a run found and, with Apply, did.
type Report struct {
	Bug     string         `json:"bug"`
	Apply   bool           `json:"apply"`
	Revert  bool           `json:"revert,omitempty"`
	Total   int            `json:"total"`
	Applied int            `json:"applied"`
	Tenants []TenantReport `json:"tenants"`
}

// Run corrects (or, without Apply, counts) the deadlines of one fault, or puts
// an applied run back with RevertPath. With an error after writing began, the
// report says what was written.
func Run(ctx context.Context, db *sql.DB, opts Options) (*Report, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = DefaultBatchSize
	}
	if opts.RevertPath != "" {
		return revert(ctx, db, opts)
	}
	f := faults[opts.Bug]
	if !opts.Before.IsZero() {
		f.before = opts.Before
	}
	tenants, err := listTenants(ctx, db, opts.Tenant)
	if err != nil {
		return nil, err
	}
	// Everything is counted before anything is written, so -expect holds for
	// the whole run.
	rep := &Report{Bug: opts.Bug, Apply: opts.Apply}
	var moves [][]move
	for _, tid := range tenants {
		tr, m, err := planTenant(ctx, db, tid, f, opts.BatchSize)
		if err != nil {
			return nil, fmt.Errorf("organization %s: %w", tid, err)
		}
		if tr.Matched == 0 {
			continue
		}
		rep.Total += tr.Correct
		rep.Tenants = append(rep.Tenants, *tr)
		moves = append(moves, m)
	}
	if !opts.Apply {
		return rep, nil
	}
	if rep.Total != opts.Expect {
		return nil, fmt.Errorf("%w (found %d, expected %d)", errExpect, rep.Total, opts.Expect)
	}
	return rep, applyAll(ctx, db, opts, rep, moves)
}

func listTenants(ctx context.Context, db *sql.DB, only *shared.ID) ([]string, error) {
	query, args := `SELECT id FROM tenants ORDER BY id`, []any{}
	if only != nil {
		query, args = `SELECT id FROM tenants WHERE id = $1`, []any{only.String()}
	}
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list organizations: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if only != nil && len(out) == 0 {
		return nil, errors.New("-tenant: no such organization")
	}
	return out, nil
}

// Render prints the report for a person.
func Render(r *Report) string {
	var b strings.Builder
	mode := "dry run (nothing changed)"
	if r.Apply {
		mode = "applied"
	}
	what := "correct"
	if r.Revert {
		what = "put back"
	}
	fmt.Fprintf(&b, "sla-correct %s: %s, %d finding(s) to %s, %d written\n", r.Bug, mode, r.Total, what, r.Applied)
	for _, t := range r.Tenants {
		fmt.Fprintf(&b, "\norganization %s: %d to %s, %d written\n", t.TenantID, t.Correct, what, t.Applied)
		if r.Revert {
			continue
		}
		fmt.Fprintf(&b, "  open %d, overdue %d -> %d\n", t.Open, t.OverdueBefore, t.OverdueAfter)
		fmt.Fprintf(&b, "  closed %d, recorded late %d -> %d\n", t.Closed, t.LateBefore, t.LateAfter)
		fmt.Fprintf(&b, "  deadlines move %d to %d days later\n", t.MinDays, t.MaxDays)
		for _, k := range slices.Sorted(maps.Keys(t.Skipped)) {
			fmt.Fprintf(&b, "  left alone (%s): %d\n", k, t.Skipped[k])
		}
	}
	if !r.Apply && r.Total > 0 {
		if r.Revert {
			b.WriteString("\nTo put them back, add -apply.\n")
		} else {
			fmt.Fprintf(&b, "\nTo apply, add: -apply -undo <new file> -expect %d\n", r.Total)
		}
	}
	return b.String()
}
