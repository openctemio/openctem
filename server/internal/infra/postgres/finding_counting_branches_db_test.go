package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// Fixed on the default branch, still on a protected branch: the canonical
// finding stays open until every counting branch (default or protected) is
// fixed. A feature branch never keeps it open.

type countingBranches struct {
	main, release, feature shared.ID
}

func (f *coverageFixture) countingBranches(t *testing.T) countingBranches {
	t.Helper()
	f.exec(t, `INSERT INTO asset_repositories (asset_id) VALUES ($1)`, f.repoAsset)
	b := countingBranches{main: shared.NewID(), release: shared.NewID(), feature: shared.NewID()}
	f.exec(t, `INSERT INTO repository_branches (id, repository_id, name, is_default) VALUES ($1, $2, 'main', true)`, b.main, f.repoAsset)
	f.exec(t, `INSERT INTO repository_branches (id, repository_id, name, is_protected) VALUES ($1, $2, 'release/1.x', true)`, b.release, f.repoAsset)
	// Named like a release line, not protected: it never counts.
	f.exec(t, `INSERT INTO repository_branches (id, repository_id, name, branch_type) VALUES ($1, $2, 'release/2.x', 'release')`, b.feature, f.repoAsset)
	return b
}

// occurrence records the finding on a branch, last seen by scanID.
func (f *coverageFixture) occurrence(t *testing.T, finding, branch shared.ID, status, scanID string) {
	t.Helper()
	f.exec(t, `INSERT INTO finding_branch_occurrences (tenant_id, finding_id, branch_id, repository_id, status, last_seen_scan_id)
		VALUES ($1, $2, $3, $4, $5, $6)`, f.tenant, finding, branch, f.repoAsset, status, scanID)
}

func (f *coverageFixture) occurrenceStatus(t *testing.T, finding, branch shared.ID) string {
	t.Helper()
	var s string
	if err := f.db.QueryRowContext(context.Background(),
		`SELECT status FROM finding_branch_occurrences WHERE finding_id = $1 AND branch_id = $2`, finding.String(), branch.String()).Scan(&s); err != nil {
		t.Fatalf("occurrence status: %v", err)
	}
	return s
}

func TestProtectedBranchKeepsFindingOpen(t *testing.T) {
	f := newCoverageFixture(t)
	ctx := context.Background()
	repo := NewFindingRepository(&DB{DB: f.db})
	b := f.countingBranches(t)

	_, earlier := f.run(t, f.scan, "completed", f.repoAsset)
	onRelease := f.finding(t, f.repoAsset, "nuclei", earlier, &b.main)
	f.occurrence(t, onRelease, b.main, "open", earlier)
	f.occurrence(t, onRelease, b.release, "open", earlier)
	onFeature := f.finding(t, f.repoAsset, "nuclei", earlier, &b.main)
	f.occurrence(t, onFeature, b.main, "open", earlier)
	f.occurrence(t, onFeature, b.feature, "open", earlier)

	// A full default-branch run that reports neither.
	cmd, today := f.run(t, f.scan, "completed", f.repoAsset)
	f.receipt(t, cmd)
	q := ingestreport.CoverageQuery{AssetIDs: []shared.ID{f.repoAsset}, ToolName: "nuclei", ProfileID: f.profile.String(), SeenScanIDs: []string{today}, CommandID: cmd}

	stale, open, kept, err := repo.RepoCoverageStaleFindings(ctx, f.tenant, q)
	if err != nil {
		t.Fatal(err)
	}
	if got := idStrings(stale); len(got) != 1 || got[0] != onFeature.String() || open != 2 || kept != 1 {
		t.Fatalf("stale = %v open = %d kept = %d; want only the feature-branch one, 2, 1", got, open, kept)
	}
	// The UPDATE re-checks: handed both ids, it closes only the one no
	// protected branch still has.
	resolved, err := repo.ResolveRepoCoverageStale(ctx, f.tenant, []shared.ID{onRelease, onFeature})
	if err != nil || len(resolved) != 1 || resolved[0] != onFeature {
		t.Fatalf("resolve = %v, %v; want only the feature-branch one", resolved, err)
	}
	if st := f.status(t, onRelease); st != "new" {
		t.Fatalf("finding still open on release/1.x: status %s, want new", st)
	}
	// The default-branch sweep marks main's occurrence fixed.
	if _, err := repo.AutoFixStaleBranchOccurrences(ctx, f.tenant, b.main, "nuclei", today); err != nil {
		t.Fatal(err)
	}

	t.Run("per-branch states", func(t *testing.T) {
		got, err := repo.ListFindingBranches(ctx, f.tenant, onRelease, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 2 || got[0].Name != "main" || !got[0].IsDefault || got[0].Status != "auto_fixed" || got[0].ResolvedAt == nil ||
			got[1].Name != "release/1.x" || !got[1].IsProtected || got[1].Status != "open" || got[1].ResolvedAt != nil {
			t.Fatalf("branches = %+v", got)
		}
		if other, err := repo.ListFindingBranches(ctx, seedTestTenant(ctx, t, f.db), onRelease, 10); err != nil || len(other) != 0 {
			t.Fatalf("cross-tenant branches = %v, %v", other, err)
		}
	})

	t.Run("backport filter", func(t *testing.T) {
		count := func(t *testing.T, actor filterspec.Actor) int64 {
			t.Helper()
			spec, err := filterspec.ParseValues(map[string][]string{"fixed_on_default_open_on_protected": {"true"}}, vulnerability.FindingFields, filterspec.Options{})
			if err != nil {
				t.Fatal(err)
			}
			w, err := filterspec.Compile(vulnerability.WithFindingDefaults(spec), vulnerability.FindingFields, actor)
			if err != nil {
				t.Fatal(err)
			}
			n, err := repo.CountWhere(ctx, w)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
		user := shared.NewID()
		full, err := filterspec.UserActor(filterspec.UserActorInput{TenantID: f.tenant, UserID: user,
			Scope: &shared.DataScope{TenantID: f.tenant, UserID: user, Unrestricted: true}})
		if err != nil {
			t.Fatal(err)
		}
		if n := count(t, full); n != 1 {
			t.Fatalf("backport list = %d, want 1 (fixed on main, open on release/1.x)", n)
		}
		// A member with no scope row sees none of it.
		scoped, err := filterspec.UserActor(filterspec.UserActorInput{TenantID: f.tenant, UserID: user,
			Scope: &shared.DataScope{TenantID: f.tenant, UserID: user}})
		if err != nil {
			t.Fatal(err)
		}
		if n := count(t, scoped); n != 0 {
			t.Fatalf("out-of-scope backport list = %d, want 0", n)
		}
		// Another tenant's caller sees none of it.
		other := seedTestTenant(ctx, t, f.db)
		cross, err := filterspec.UserActor(filterspec.UserActorInput{TenantID: other, UserID: user,
			Scope: &shared.DataScope{TenantID: other, UserID: user, Unrestricted: true}})
		if err != nil {
			t.Fatal(err)
		}
		if n := count(t, cross); n != 0 {
			t.Fatalf("cross-tenant backport list = %d, want 0", n)
		}
	})

	t.Run("a feature or default branch never settles", func(t *testing.T) {
		for name, br := range map[string]shared.ID{"named release": b.feature, "default": b.main} {
			if got, err := repo.ResolveFixedOnEveryCountingBranch(ctx, f.tenant, br, []shared.ID{onRelease}); err != nil || len(got) != 0 {
				t.Fatalf("%s branch settled %v, %v", name, got, err)
			}
		}
		// Not fixed on release yet: nothing to settle.
		if got, err := repo.ResolveFixedOnEveryCountingBranch(ctx, f.tenant, b.release, []shared.ID{onRelease}); err != nil || len(got) != 0 {
			t.Fatalf("settled while still open on release: %v, %v", got, err)
		}
	})

	t.Run("release fixed later by a full scan of release resolves", func(t *testing.T) {
		_, releaseScan := f.run(t, f.scan, "completed", f.repoAsset)
		fixed, err := repo.AutoFixStaleBranchOccurrences(ctx, f.tenant, b.release, "nuclei", releaseScan)
		if err != nil || len(fixed) != 1 || fixed[0] != onRelease {
			t.Fatalf("release sweep = %v, %v", fixed, err)
		}
		// Another tenant's call settles nothing.
		if got, err := repo.ResolveFixedOnEveryCountingBranch(ctx, seedTestTenant(ctx, t, f.db), b.release, fixed); err != nil || len(got) != 0 {
			t.Fatalf("cross-tenant settle = %v, %v", got, err)
		}
		got, err := repo.ResolveFixedOnEveryCountingBranch(ctx, f.tenant, b.release, fixed)
		if err != nil || len(got) != 1 || got[0] != onRelease {
			t.Fatalf("settle = %v, %v; want the finding", got, err)
		}
		if st := f.status(t, onRelease); st != "resolved" {
			t.Fatalf("status = %s, want resolved", st)
		}
		var entries int
		if err := f.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_activities
			WHERE finding_id = $1 AND activity_type = 'auto_resolved'`, onRelease.String()).Scan(&entries); err != nil || entries != 1 {
			t.Fatalf("timeline entries = %d, %v; want 1", entries, err)
		}
	})

	t.Run("a sighting on a counting branch may reopen it", func(t *testing.T) {
		fp := "fp-" + onRelease.String()
		got, err := repo.CountingBranchFixedFingerprints(ctx, f.tenant, []string{fp})
		if err != nil || !got[fp] {
			t.Fatalf("scan-fixed lookup = %v, %v", got, err)
		}
		if other, err := repo.CountingBranchFixedFingerprints(ctx, seedTestTenant(ctx, t, f.db), []string{fp}); err != nil || other[fp] {
			t.Fatalf("cross-tenant lookup = %v, %v", other, err)
		}
		// A finding a person closed is not scan-fixed.
		f.exec(t, `UPDATE findings SET verification = NULL WHERE id = $1`, onRelease)
		if got, _ := repo.CountingBranchFixedFingerprints(ctx, f.tenant, []string{fp}); got[fp] {
			t.Fatal("a closure without scan verification counted as scan-fixed")
		}
	})
}

// A feature branch's open occurrence never blocks the close, and its scan
// marks only its own occurrences.
func TestFeatureBranchNeverBlocksClose(t *testing.T) {
	f := newCoverageFixture(t)
	ctx := context.Background()
	repo := NewFindingRepository(&DB{DB: f.db})
	b := f.countingBranches(t)

	_, earlier := f.run(t, f.scan, "completed", f.repoAsset)
	id := f.finding(t, f.repoAsset, "nuclei", earlier, &b.main)
	f.occurrence(t, id, b.main, "auto_fixed", earlier)
	f.occurrence(t, id, b.release, "open", earlier)
	f.occurrence(t, id, b.feature, "open", earlier)
	_, scan := f.run(t, f.scan, "completed", f.repoAsset)

	// The not-protected branch's sweep marks its own occurrence and settles nothing.
	fixed, err := repo.AutoFixStaleBranchOccurrences(ctx, f.tenant, b.feature, "nuclei", scan)
	if err != nil || len(fixed) != 1 {
		t.Fatalf("feature sweep = %v, %v", fixed, err)
	}
	if got, err := repo.ResolveFixedOnEveryCountingBranch(ctx, f.tenant, b.feature, fixed); err != nil || len(got) != 0 {
		t.Fatalf("feature branch settled %v, %v", got, err)
	}
	if st := f.occurrenceStatus(t, id, b.release); st != "open" {
		t.Fatalf("release occurrence = %s, want open", st)
	}
	// Re-open the feature occurrence: release's fix still resolves.
	f.exec(t, `UPDATE finding_branch_occurrences SET status = 'open' WHERE finding_id = $1 AND branch_id = $2`, id, b.feature)
	fixed, err = repo.AutoFixStaleBranchOccurrences(ctx, f.tenant, b.release, "nuclei", scan)
	if err != nil || len(fixed) != 1 {
		t.Fatalf("release sweep = %v, %v", fixed, err)
	}
	if got, err := repo.ResolveFixedOnEveryCountingBranch(ctx, f.tenant, b.release, fixed); err != nil || len(got) != 1 {
		t.Fatalf("an open feature-branch occurrence blocked the close: %v, %v", got, err)
	}
}

// A repository with two branches marked default: a full scan of one proves
// nothing about a finding that is open on the other.
func TestDefaultBranchScanClosesOnlyItsBranch(t *testing.T) {
	f := newCoverageFixture(t)
	ctx := context.Background()
	repo := NewFindingRepository(&DB{DB: f.db})
	b := f.countingBranches(t)
	develop := shared.NewID()
	f.exec(t, `INSERT INTO repository_branches (id, repository_id, name, is_default) VALUES ($1, $2, 'develop', true)`, develop, f.repoAsset)

	_, earlier := f.run(t, f.scan, "completed", f.repoAsset)
	onDevelop := f.finding(t, f.repoAsset, "nuclei", earlier, &develop)
	f.occurrence(t, onDevelop, develop, "open", earlier)
	onMain := f.finding(t, f.repoAsset, "nuclei", earlier, &b.main)
	f.occurrence(t, onMain, b.main, "open", earlier)

	cmd, today := f.run(t, f.scan, "completed", f.repoAsset)
	f.receipt(t, cmd)
	q := ingestreport.CoverageQuery{AssetIDs: []shared.ID{f.repoAsset}, ToolName: "nuclei", ProfileID: f.profile.String(),
		SeenScanIDs: []string{today}, CommandID: cmd, Branch: "main"}
	stale, _, _, err := repo.RepoCoverageStaleFindings(ctx, f.tenant, q)
	if err != nil {
		t.Fatal(err)
	}
	if len(stale) != 0 {
		t.Fatalf("closes %v while two branches are marked default", idStrings(stale))
	}
	if unclear, err := repo.ReposWithoutOneDefaultBranch(ctx, f.tenant, []shared.ID{f.repoAsset}); err != nil || len(unclear) != 1 {
		t.Fatalf("repository without one default branch: %v %v", unclear, err)
	}
	if other, err := repo.ReposWithoutOneDefaultBranch(ctx, shared.NewID(), []shared.ID{f.repoAsset}); err != nil || len(other) != 0 {
		t.Fatalf("another organization learns about the repository: %v %v", other, err)
	}

	// Only main is the default: its scan still proves nothing about a
	// finding whose own branch is another one.
	f.exec(t, `UPDATE repository_branches SET is_default = false WHERE id = $1`, develop)
	if stale, _, _, err = repo.RepoCoverageStaleFindings(ctx, f.tenant, q); err != nil {
		t.Fatal(err)
	}
	if got := idStrings(stale); len(got) != 1 || got[0] != onMain.String() {
		t.Fatalf("a scan of main would close %v, want only %s", got, onMain)
	}
	q.Branch = "develop"
	if stale, _, _, err = repo.RepoCoverageStaleFindings(ctx, f.tenant, q); err != nil || len(stale) != 0 {
		t.Fatalf("a scan of develop closes findings of main: %v %v", idStrings(stale), err)
	}
}
