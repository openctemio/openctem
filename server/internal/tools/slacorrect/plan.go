package slacorrect

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Why a finding with the fault's history entry is left alone.
const (
	skipDeadlineChanged = "deadline_changed_since"
	skipTightenings     = "shortened_more_than_once"
	skipClassChanged    = "priority_changed"
	skipTool            = "not_a_version_match"
	skipConfidence      = "confidence_not_below_threshold"
	skipKEV             = "known_exploited"
	skipConfirmed       = "confirmed"
	skipPinned          = "priority_set_by_a_person"
	skipNoDate          = "no_recorded_date"
)

// candidateSQL reads one page of the organization's findings whose history has
// the fault's entry: a tightening for a raise from $4 to $5 written before $6.
// The count of tightenings leaves out the one the database writes by itself
// when a revert of this command puts an earlier date back.
const candidateSQL = `
	SELECT f.id, is_open_finding_status(f.status), COALESCE(f.priority_class, ''), f.sla_deadline,
	       COALESCE(f.sla_status, ''), f.resolved_at, f.tool_name, f.confidence,
	       COALESCE(f.is_in_kev, false), COALESCE(f.priority_class_override, false),
	       COALESCE(f.metadata->'version_match' ? 'confirmed_by', false),
	       r.id, COALESCE(r.changes->>'previous_sla_deadline', ''), COALESCE(r.changes->>'sla_deadline', ''),
	       (SELECT count(*) FROM finding_activities t
	         WHERE t.tenant_id = $1 AND t.finding_id = f.id AND t.activity_type = 'sla_deadline_tightened'
	           AND NOT EXISTS (SELECT 1 FROM finding_activities v
	                WHERE v.tenant_id = $1 AND v.finding_id = f.id AND v.activity_type = 'sla_rebaselined'
	                  AND v.changes->>'reason' = 'platform_correction_reverted' AND v.created_at = t.created_at))
	FROM findings f
	JOIN LATERAL (
		SELECT a.id, a.changes FROM finding_activities a
		 WHERE a.tenant_id = $1 AND a.finding_id = f.id
		   AND a.activity_type = 'sla_deadline_tightened' AND a.created_at < $6
		   AND a.changes->>'reason' = 'priority_raised'
		   AND a.changes->>'previous_priority_class' = $4 AND a.changes->>'priority_class' = $5
		 ORDER BY a.created_at DESC LIMIT 1
	) r ON true
	WHERE f.tenant_id = $1 AND f.id > $2 AND f.sla_deadline IS NOT NULL
	ORDER BY f.id
	LIMIT $3`

type candidate struct {
	id, class, slaStatus, tool, entry, previous, set string
	open, kev, pinned, confirmed                     bool
	deadline                                         time.Time
	resolved                                         sql.NullTime
	confidence                                       sql.NullInt64
	tightenings                                      int
}

// move is one deadline to change.
type move struct {
	id, status, entry string
	from, to          time.Time
}

// judge returns the move for a candidate, or why it is left alone. The new
// date is the one the history recorded before the fault, and nothing else.
func judge(c candidate, f fault) (move, string) {
	// The history keeps whole seconds.
	set, err := time.Parse(time.RFC3339, c.set)
	if err != nil || c.deadline.UTC().Format(time.RFC3339) != set.UTC().Format(time.RFC3339) {
		return move{}, skipDeadlineChanged
	}
	switch {
	case c.tightenings != 1:
		return move{}, skipTightenings
	case c.class != string(f.from):
		return move{}, skipClassChanged
	case c.tool != f.tool:
		return move{}, skipTool
	case !c.confidence.Valid || c.confidence.Int64 >= int64(f.confidenceBelow):
		return move{}, skipConfidence
	case c.kev:
		return move{}, skipKEV
	case c.confirmed:
		return move{}, skipConfirmed
	case c.pinned:
		return move{}, skipPinned
	}
	to, err := time.Parse(time.RFC3339, c.previous)
	if err != nil || !to.After(c.deadline) {
		return move{}, skipNoDate
	}
	return move{id: c.id, status: c.slaStatus, entry: c.entry, from: c.deadline, to: to}, ""
}

func planTenant(ctx context.Context, db *sql.DB, tid string, f fault, batch int) (*TenantReport, []move, error) {
	tr := &TenantReport{TenantID: tid, Skipped: map[string]int{}}
	var moves []move
	now := time.Now().UTC()
	after := "00000000-0000-0000-0000-000000000000"
	for {
		page, err := readPage(ctx, db, tid, after, f, batch)
		if err != nil {
			return nil, nil, err
		}
		for _, c := range page {
			tr.Matched++
			m, why := judge(c, f)
			if why != "" {
				tr.Skipped[why]++
				continue
			}
			tr.count(c, m, now)
			moves = append(moves, m)
		}
		if len(page) < batch {
			return tr, moves, nil
		}
		after = page[len(page)-1].id
	}
}

func (t *TenantReport) count(c candidate, m move, now time.Time) {
	days := int(m.to.Sub(m.from).Round(24*time.Hour) / (24 * time.Hour))
	if t.Correct == 0 || days < t.MinDays {
		t.MinDays = days
	}
	t.MaxDays = max(t.MaxDays, days)
	t.Correct++
	if c.open {
		t.Open++
		if m.from.Before(now) {
			t.OverdueBefore++
		}
		if m.to.Before(now) {
			t.OverdueAfter++
		}
		return
	}
	t.Closed++
	if c.slaStatus != string(vulnerability.SLAStatusExceeded) {
		return
	}
	t.LateBefore++
	if !c.resolved.Valid || c.resolved.Time.After(m.to) {
		t.LateAfter++
	}
}

func readPage(ctx context.Context, db *sql.DB, tid, after string, f fault, limit int) ([]candidate, error) {
	rows, err := db.QueryContext(ctx, candidateSQL, tid, after, limit, string(f.from), string(f.to), f.before)
	if err != nil {
		return nil, fmt.Errorf("read findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []candidate
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.id, &c.open, &c.class, &c.deadline, &c.slaStatus, &c.resolved, &c.tool, &c.confidence,
			&c.kev, &c.pinned, &c.confirmed, &c.entry, &c.previous, &c.set, &c.tightenings); err != nil {
			return nil, fmt.Errorf("scan finding: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
