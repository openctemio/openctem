package postgres

import (
	"testing"
	"time"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/sourceretire"
	"github.com/openctemio/openctem/server/pkg/domain/vex"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// A file imported after the decision that saw the finding before the evidence
// is no news: the choice stays. One that saw it later ends it.
func TestKeepOpen_AnOlderFileIsNoNews_DB(t *testing.T) {
	f := newCoverageFixture(t)
	repo := NewFindingRepository(&DB{DB: f.db})
	id := f.finding(t, f.host, "nuclei", "s0", nil)
	f.keep(t, id)
	var fp string
	if err := f.db.QueryRowContext(t.Context(), `SELECT fingerprint FROM findings WHERE id = $1`, id.String()).Scan(&fp); err != nil {
		t.Fatal(err)
	}
	sight := func(at time.Time) {
		t.Helper()
		again, err := vulnerability.NewFinding(f.tenant, f.host, vulnerability.FindingSourceDAST, "nuclei", vulnerability.SeverityHigh, "m")
		if err != nil {
			t.Fatal(err)
		}
		again.SetFingerprint(fp)
		again.ObservedAt(at)
		if n, err := repo.EnrichBatchByFingerprints(t.Context(), f.tenant, []*vulnerability.Finding{again}, "s1"); err != nil || n != 1 {
			t.Fatalf("sighting: %d, %v", n, err)
		}
	}
	for _, c := range []struct {
		ago  time.Duration
		want string
	}{{45 * time.Minute, "new"}, {10 * time.Minute, "resolved"}} {
		sight(time.Now().Add(-c.ago))
		if _, err := repo.ResolveCoverageStale(t.Context(), f.tenant, []shared.ID{id}); err != nil {
			t.Fatal(err)
		}
		if got := f.status(t, id); got != c.want {
			t.Errorf("a file that saw it %v ago: %s, want %s", c.ago, got, c.want)
		}
	}
}

// Taking the asset out of scope closes a kept finding: the preview counts it
// for the caller only, the timeline names the person, and the choice holds
// again when the asset comes back.
func TestKeepOpen_AssetOutOfScope_DB(t *testing.T) {
	f, other := newCoverageFixture(t), newCoverageFixture(t)
	ctx := t.Context()
	db := &DB{DB: f.db}
	person := f.user(t)
	kept, plain := f.finding(t, f.host, "nuclei", "s0", nil), f.finding(t, f.host, "nuclei", "s0", nil)
	f.keep(t, kept)
	for _, x := range []*coverageFixture{f, other} {
		x.exec(t, `UPDATE assets SET name = 'sold.example.com', asset_type = 'domain' WHERE id = $1`, x.host)
	}
	theirs := other.finding(t, other.host, "nuclei", "s0", nil)
	other.keep(t, theirs)

	cov := NewScopeCoverageRepository(db)
	items := []scopeapp.BulkExclusionItem{{ExclusionType: "domain", Pattern: "sold.example.com"}}
	for name, c := range map[string]struct {
		scope      *shared.DataScope
		open, kept int
	}{
		"everything":                 {nil, 2, 1},
		"a member without the asset": {&shared.DataScope{TenantID: f.tenant, UserID: person}, 0, 0},
	} {
		m, err := cov.ExclusionMatches(ctx, f.tenant, c.scope, items)
		if err != nil || m[0].OpenFindings != c.open || m[0].KeptOpenFindings != c.kept {
			t.Errorf("%s: the preview says %+v, %v; want %d open, %d kept", name, m, err, c.open, c.kept)
		}
	}

	f.exec(t, `INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status, approved_by, approved_at, created_by, kind)
		VALUES ($1, 'domain', 'sold.example.com', 'sold', 'active', $2::text, now(), $2::text, 'not_ours')`, f.tenant, person)
	if ids, err := NewScopeEffectsRepository(db).CloseOutOfScope(ctx, f.tenant, 100); err != nil || len(ids) != 2 {
		t.Fatalf("closed %d, %v", len(ids), err)
	}
	named := func(id shared.ID) (n int) {
		t.Helper()
		if err := f.db.QueryRowContext(ctx, `SELECT count(*) FROM finding_activities WHERE finding_id = $1 AND actor_id = $2
			AND changes->>'event' = 'kept_open_out_of_scope'`, id.String(), person.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if named(kept) != 1 || named(plain) != 0 {
		t.Errorf("the act and the person: %d on the kept finding, %d on the other; want 1 and 0", named(kept), named(plain))
	}
	if got := other.status(t, theirs); got != "new" {
		t.Errorf("another organization's finding is %s", got)
	}

	f.exec(t, `UPDATE scope_exclusions SET status = 'expired' WHERE tenant_id = $1`, f.tenant)
	if ids, err := NewScopeEffectsRepository(db).ReopenBackInScope(ctx, f.tenant, 100); err != nil || len(ids) != 2 {
		t.Fatalf("reopened %d, %v", len(ids), err)
	}
	if _, err := NewFindingRepository(db).ResolveCoverageStale(ctx, f.tenant, []shared.ID{kept, plain}); err != nil {
		t.Fatal(err)
	}
	if k, p := f.status(t, kept), f.status(t, plain); k != "new" || p != "resolved" {
		t.Errorf("back in scope, then a scan without them: kept %s, other %s", k, p)
	}
}

// Retiring a source archives a kept finding too: the preview counts it and
// the timeline names the person.
func TestKeepOpen_SourceRetired_DB(t *testing.T) {
	f := newRetireFixture(t)
	kept, plain, elsewhere := f.seed(f.tenant, "kept", "new", "high"), f.seed(f.tenant, "plain", "new", "high"), f.seed(f.tenant, "elsewhere", "new", "high")
	f.junk(f.tenant, kept)
	f.junk(f.tenant, plain)
	person := shared.NewID()
	const keep = `UPDATE findings SET last_seen_at = NOW() - interval '1 hour', kept_open_evidence_at = NOW() WHERE id = $1`
	for _, q := range []struct {
		sql string
		arg shared.ID
	}{
		{keep, kept},
		{keep, elsewhere},
		{`INSERT INTO users (id, email, name) VALUES ($1::uuid, 'retire-' || $1::text || '@example.com', 'Reviewer')`, person},
	} {
		if _, err := f.db.ExecContext(f.ctx, q.sql, q.arg.String()); err != nil {
			t.Fatal(err)
		}
	}
	opts, err := sourceretire.Options{}.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	p, err := f.repo.Preview(f.ctx, f.tenant, f.selector(), opts, nil)
	if err != nil || p.Archive != 2 || p.KeptOpen != 1 {
		t.Fatalf("preview: %+v, %v; want 2 archived, 1 kept open", p, err)
	}
	ret, err := f.repo.Create(f.ctx, &sourceretire.Retirement{TenantID: f.tenant, Selector: f.selector(), Options: opts,
		Reason: "junk scanner, wrong results", Label: "junk", RetiredBy: &person})
	if err != nil {
		t.Fatal(err)
	}
	if ids := f.archiveAll(f.tenant, ret.ID); len(ids) != 2 {
		t.Fatalf("archived %d", len(ids))
	}
	var n int
	if err := f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM finding_activities WHERE finding_id = $1 AND actor_id = $2 AND source = 'source_retire'`,
		kept.String(), person.String()).Scan(&n); err != nil || n != 1 {
		t.Errorf("the timeline names the act and the person %d times, %v", n, err)
	}
}

// A supplier statement that calls a kept finding fixed is on the timeline once
// per choice, not once per import.
func TestKeepOpen_StatementNotedOnce_DB(t *testing.T) {
	f := newCoverageFixture(t)
	repo := NewVEXStatementRepository(&DB{DB: f.db})
	id := f.finding(t, f.host, "nuclei", "s0", nil)
	f.keep(t, id)
	notes := func() (n int) {
		t.Helper()
		if err := f.db.QueryRowContext(t.Context(), `SELECT count(*) FROM finding_activities WHERE finding_id = $1
			AND changes->>'event' = 'kept_open_statement_fixed'`, id.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	write := func() {
		t.Helper()
		for range 3 {
			if _, err := repo.WriteEffects(t.Context(), f.tenant, []vex.Effect{{FindingID: id, OldStatus: "new", HeldByKeepOpen: true}}, vex.InForce{Now: time.Now()}); err != nil {
				t.Fatal(err)
			}
		}
	}
	write()
	if n := notes(); n != 1 || f.status(t, id) != "new" {
		t.Errorf("%d entries after three imports, status %s; want 1 and new", n, f.status(t, id))
	}
	// A new choice, on newer evidence, is noted again.
	f.exec(t, `UPDATE findings SET kept_open_evidence_at = clock_timestamp() WHERE id = $1`, id)
	write()
	if n := notes(); n != 2 {
		t.Errorf("%d entries after a second choice, want 2", n)
	}
}
