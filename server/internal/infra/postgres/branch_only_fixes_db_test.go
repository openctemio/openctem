package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Branch-only findings are in no automatic fix and no emerging-threat alert
// (docs/architecture/branch-only-findings.md); once a counting branch sees
// them they are. Every read is per tenant. Requires DATABASE_URL.
func TestBranchOnly_OutOfFixesAndThreatAlerts(t *testing.T) {
	ctx := context.Background()
	f := newBranchOnlyFixture(ctx, t)
	db := &DB{DB: f.db}
	keys, suggestions, alerts := NewFindingRemediationKeyRepository(db), NewRemediationSuggestionRepository(db), NewThreatAlertRepository(db)
	closed := []string{"resolved", "false_positive", "accepted", "duplicate"}
	const cve, key = "CVE-2077-0001", "upgrade:go:example:1.2.3"

	other := seedTestTenant(ctx, t, f.db)
	otherRepo := shared.NewID()
	f.repoAsset(ctx, t, other, otherRepo)

	id, _ := f.finding(ctx, t, f.tenant, f.repo, &f.feature)
	otherID, _ := f.finding(ctx, t, other, otherRepo, nil)
	f.exec(ctx, t, `UPDATE findings SET cve_id = $1 WHERE id = ANY($2::uuid[])`, cve, pq.Array([]string{id.String(), otherID.String()}))
	f.exec(ctx, t, `INSERT INTO vuln_events (vuln_id, kind, at) VALUES ($1, 'published', NOW())`, cve)
	t.Cleanup(func() {
		_, _ = f.db.ExecContext(context.Background(), `DELETE FROM vuln_events WHERE vuln_id = $1`, cve)
	})
	for tenant, fid := range map[shared.ID]shared.ID{f.tenant: id, other: otherID} {
		if err := keys.Upsert(ctx, tenant, fid, key, "Upgrade example"); err != nil {
			t.Fatal(err)
		}
	}
	queued := func() bool {
		t.Helper()
		var ok bool
		if err := f.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM threat_alert_queue WHERE tenant_id = $1 AND vuln_id = $2)`,
			f.tenant.String(), cve).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	// want is how many findings each surface shows for the tenant.
	check := func(stage string, tenant shared.ID, want int) {
		t.Helper()
		cands, err := suggestions.Candidates(ctx, tenant)
		if err != nil || len(cands) != want {
			t.Fatalf("%s: candidates = %d (%v), want %d", stage, len(cands), err, want)
		}
		groups, err := keys.ListGroups(ctx, tenant, closed, nil)
		if err != nil || len(groups) != want {
			t.Fatalf("%s: groups = %d (%v), want %d", stage, len(groups), err, want)
		}
		ids, err := keys.OpenFindingIDs(ctx, tenant, key, closed, nil)
		if err != nil || len(ids) != want {
			t.Fatalf("%s: group findings = %d (%v), want %d", stage, len(ids), err, want)
		}
		total, _, err := keys.CountByKey(ctx, tenant, key, closed)
		if err != nil || total != int64(want) {
			t.Fatalf("%s: count by key = %d (%v), want %d", stage, total, err, want)
		}
		assets, err := alerts.AffectedAssets(ctx, tenant, cve)
		if err != nil || len(assets) != want {
			t.Fatalf("%s: affected assets = %d (%v), want %d", stage, len(assets), err, want)
		}
		vulns, err := alerts.ActiveWindowVulns(ctx, tenant, time.Now().Add(-time.Hour), time.Now().Add(-time.Hour))
		if err != nil || len(vulns) != want {
			t.Fatalf("%s: active window = %v (%v), want %d", stage, vulns, err, want)
		}
		by, err := alerts.TenantsAffectedBy(ctx, []string{cve})
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, x := range by[cve] {
			if x == tenant {
				n++
			}
		}
		if n != want {
			t.Fatalf("%s: tenant affected %d times, want %d", stage, n, want)
		}
	}

	check("on a feature branch only", f.tenant, 0)
	check("another organization", other, 1)
	if queued() {
		t.Fatal("a branch-only finding queued an alert")
	}
	// Another organization's promotion changes nothing here.
	f.exec(ctx, t, `SELECT promote_branch_only_findings($1, ARRAY[$2]::uuid[])`, other.String(), id.String())
	check("after another organization's promotion", f.tenant, 0)

	// The branch starts to count: the finding is exposure everywhere, and its
	// CVE is planned although the organization had no alert for it.
	f.exec(ctx, t, `UPDATE repository_branches SET is_protected = TRUE WHERE id = $1`, f.feature.String())
	check("promoted", f.tenant, 1)
	if !queued() {
		t.Fatal("a promoted finding did not queue its alert")
	}
}
