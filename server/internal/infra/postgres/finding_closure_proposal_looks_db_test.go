package postgres

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

func (f *coverageFixture) look(t *testing.T, repo *FindingRepository, id shared.ID, tool string, at time.Time) {
	t.Helper()
	if _, err := repo.RecordClosureProposals(context.Background(), f.tenant, []vulnerability.ClosureProposalRecord{{
		FindingID: id, Method: vulnerability.ClosureMethodCoveredScan, CommandID: shared.NewID(),
		Evidence: map[string]any{"tool": tool}, EvidenceAt: at}}); err != nil {
		t.Fatalf("record: %v", err)
	}
}

func (f *coverageFixture) pendingLooks(t *testing.T, id shared.ID) (looks sql.NullInt64, tool string) {
	t.Helper()
	if err := f.db.QueryRowContext(context.Background(), `SELECT looks, evidence->>'tool' FROM finding_closure_proposals
		WHERE tenant_id = $1 AND finding_id = $2 AND state = 'pending'`, f.tenant.String(), id.String()).Scan(&looks, &tool); err != nil {
		t.Fatalf("pending proposal: %v", err)
	}
	return looks, tool
}

// The number of clean looks in a row: only a later look counts, the same look
// delivered twice or an older one arriving late changes nothing, a sighting in
// between starts again, and a proposal from before the count has none.
func TestClosureProposals_Looks_DB(t *testing.T) {
	f := newCoverageFixture(t)
	repo := NewFindingRepository(&DB{DB: f.db})
	now := time.Now().UTC()

	a := f.finding(t, f.host, "nuclei", "", nil)
	f.exec(t, `UPDATE findings SET last_seen_at = $2 WHERE id = $1`, a, now.Add(-10*time.Hour))
	f.look(t, repo, a, "first", now.Add(-3*time.Hour))
	if n, _ := f.pendingLooks(t, a); n.Int64 != 1 {
		t.Fatalf("first look: %v, want 1", n)
	}
	f.look(t, repo, a, "second", now.Add(-2*time.Hour))
	if n, tool := f.pendingLooks(t, a); n.Int64 != 2 || tool != "second" {
		t.Fatalf("second look: %v %s, want 2 second", n, tool)
	}
	f.look(t, repo, a, "second again", now.Add(-2*time.Hour))
	f.look(t, repo, a, "older", now.Add(-3*time.Hour))
	if n, tool := f.pendingLooks(t, a); n.Int64 != 2 || tool != "second" {
		t.Fatalf("repeated and older looks: %v %s, want 2 second", n, tool)
	}
	// Seen after the evidence, then clean again before any sweep.
	f.exec(t, `UPDATE findings SET last_seen_at = $2 WHERE id = $1`, a, now.Add(-90*time.Minute))
	f.look(t, repo, a, "after a sighting", now.Add(-time.Hour))
	if n, _ := f.pendingLooks(t, a); n.Int64 != 1 {
		t.Fatalf("after a sighting: %v, want 1", n)
	}

	old := f.finding(t, f.host, "nuclei", "", nil)
	f.exec(t, `INSERT INTO finding_closure_proposals (tenant_id, finding_id, method, evidence, evidence_at)
		VALUES ($1, $2, 'covered_scan', '{"tool":"before"}', $3)`, f.tenant, old, now.Add(-5*time.Hour))
	f.look(t, repo, old, "later", now)
	if n, tool := f.pendingLooks(t, old); n.Valid || tool != "later" {
		t.Fatalf("proposal from before the count: %v %s, want NULL later", n, tool)
	}
}

// What the finding page reads: the pending proposal, since when it is clean and
// how often it came back.
func TestClosureProposals_OfOneFinding_DB(t *testing.T) {
	f := newCoverageFixture(t)
	other := newCoverageFixture(t)
	repo := NewFindingRepository(&DB{DB: f.db})
	ctx := context.Background()

	a := f.finding(t, f.host, "nuclei", "", nil)
	if p, err := repo.ClosureProposalOfFinding(ctx, f.tenant, nil, a); err != nil || p != nil {
		t.Fatalf("no proposal: %+v, %v", p, err)
	}
	past := `INSERT INTO finding_closure_proposals (tenant_id, finding_id, method, state, evidence_at, decided_at, reason)
		VALUES ($1, $2, 'covered_scan', 'canceled', NOW(), NOW(), $3)`
	f.exec(t, past, f.tenant, a, "seen_again")
	f.exec(t, past, f.tenant, a, "seen_again")
	f.exec(t, past, f.tenant, a, "status_changed")

	seen := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	f.exec(t, `UPDATE findings SET last_seen_at = $2 WHERE id = $1`, a, seen)
	f.look(t, repo, a, "nuclei", seen.Add(24*time.Hour))
	p, err := repo.ClosureProposalOfFinding(ctx, f.tenant, nil, a)
	if err != nil || p == nil {
		t.Fatalf("proposal: %+v, %v", p, err)
	}
	if p.CameBack != 2 || p.Looks == nil || *p.Looks != 1 || p.Tool != "nuclei" || p.Method != vulnerability.ClosureMethodCoveredScan ||
		!p.CleanSince.Equal(seen) || !p.EvidenceAt.Equal(seen.Add(24*time.Hour)) || p.ID.IsZero() {
		t.Fatalf("proposal = %+v", p)
	}
	if p, err := repo.ClosureProposalOfFinding(ctx, other.tenant, nil, a); err != nil || p != nil {
		t.Fatalf("other organization: %+v, %v", p, err)
	}
	restricted := &shared.DataScope{TenantID: f.tenant, UserID: f.user(t)}
	if p, err := repo.ClosureProposalOfFinding(ctx, f.tenant, restricted, a); err != nil || p != nil {
		t.Fatalf("outside the data scope: %+v, %v", p, err)
	}
	// Seen again, before the sweep canceled it: nothing waits.
	f.exec(t, `UPDATE findings SET last_seen_at = NOW() WHERE id = $1`, a)
	if p, err := repo.ClosureProposalOfFinding(ctx, f.tenant, nil, a); err != nil || p != nil {
		t.Fatalf("seen again: %+v, %v", p, err)
	}
}
