package integration

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// A finding without a CVE takes the one a person set on the finding merged
// into it (docs/specs/person-values-survive-scan.md, R9). What was computed for
// "no CVE" follows: the merge queues the asset, and the finding-priority worker
// writes EPSS, KEV, the exploit feed, the class and the deadline of that CVE.
// An edit that read the finding before the merge is refused, so it never puts
// the old classification back.
func TestPersonCVE_MergeRecomputesAndRefusesStaleEdits(t *testing.T) {
	// Not computed: every figure of the survivor comes from its own recompute.
	t.Run("merged finding not computed yet", func(t *testing.T) { personCVEMerge(t, false) })
	// Computed: the survivor takes the shorter deadline with its reason.
	t.Run("merged finding computed", func(t *testing.T) { personCVEMerge(t, true) })
}

func personCVEMerge(t *testing.T, computed bool) {
	t.Helper()
	fx := newScoringFixture(t)
	fx.withSLA(t)
	ctx := context.Background()
	tid := fx.newTenant(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := fx.db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	cve := "CVE-2095-" + strings.ToUpper(uuid.NewString()[:8])
	t.Cleanup(func() {
		for _, q := range []string{`DELETE FROM kev_catalog WHERE cve_id = $1`, `DELETE FROM epss_scores WHERE cve_id = $1`, `DELETE FROM vuln_ssvc WHERE cve_id = $1`} {
			_, _ = fx.db.ExecContext(ctx, q, cve)
		}
		_, _ = fx.db.ExecContext(ctx, `DELETE FROM sla_policies WHERE tenant_id = $1`, tid.String())
	})
	fx.setDefaultPolicy(t, tid, 90)
	exec(`INSERT INTO kev_catalog (cve_id, vulnerability_name, date_added) VALUES ($1, 'IT', CURRENT_DATE)`, cve)
	exec(`INSERT INTO epss_scores (cve_id, epss_score) VALUES ($1, 0.7)`, cve)
	exec(`INSERT INTO vuln_ssvc (cve_id, exploitation, updated_at, synced_at) VALUES ($1, 'active', now() - interval '1 day', now())`, cve)

	aid := fx.newAsset(t, tid, "github.com/acme/person-cve-merge")
	survivor := fx.newFinding(t, tid, aid, vulnerability.SeverityLow, "person-cve-survivor")
	loser := fx.newFinding(t, tid, aid, vulnerability.SeverityLow, "person-cve-loser")
	key := vulnerability.IdentityKey{Version: 2, Kind: "test", Fields: []vulnerability.IdentityField{
		{Name: vulnerability.IdentityFieldAsset, Value: aid.String()}, {Name: "rule", Value: "person-cve"}}}
	exec(`UPDATE findings SET created_at = created_at - interval '1 hour', fingerprint = $2 WHERE id = $1`, survivor.String(), key.Fingerprint())
	far := time.Now().Add(80 * 24 * time.Hour).UTC().Truncate(time.Second)
	exec(`UPDATE findings SET sla_deadline = $2 WHERE tenant_id = $1`, tid.String(), far)
	fx.drain(t, aid)

	person := shared.NewID().String()
	l, err := fx.findings.GetByID(ctx, tid, loser)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.ClassifyByPerson(person, cve, nil, "", nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := fx.findings.Update(ctx, l); err != nil {
		t.Fatal(err)
	}
	if computed {
		fx.drain(t, aid)
	} else {
		exec(`DELETE FROM finding_priority_queue WHERE asset_id = $1`, aid.String())
	}

	type figures struct {
		cve, feed, class string
		epss             sql.NullFloat64
		kev, capped      bool
		deadline         time.Time
	}
	read := func() (f figures) {
		t.Helper()
		if err := fx.db.QueryRowContext(ctx, `SELECT COALESCE(cve_id, ''), COALESCE(exploit_feed, ''), COALESCE(priority_class, ''),
			epss_score, COALESCE(is_in_kev, false), sla_kev_capped, sla_deadline FROM findings WHERE tenant_id = $1 AND id = $2`,
			tid.String(), survivor.String()).Scan(&f.cve, &f.feed, &f.class, &f.epss, &f.kev, &f.capped, &f.deadline); err != nil {
			t.Fatal(err)
		}
		return f
	}
	if f := read(); f.cve != "" || f.kev || f.epss.Valid || f.feed != "" || f.class == "P0" || f.class == "P1" || !f.deadline.Equal(far) {
		t.Fatalf("before the merge: %+v, want the figures of a low finding without a CVE", f)
	}
	stale, err := fx.findings.GetByID(ctx, tid, survivor)
	if err != nil {
		t.Fatal(err)
	}
	if fx.queued(t, aid) {
		t.Fatal("the asset is queued before the merge")
	}

	merged, err := fx.findings.MergeStaleKey(ctx, tid, "person-cve-loser-"+aid.String()[:8], key, vulnerability.AdoptGuard{AssetID: aid.String()})
	if err != nil || !merged {
		t.Fatalf("merge: %v, %v", merged, err)
	}

	// A person's edit of the copy read before the merge.
	if err := stale.ClassifyByPerson(person, "", nil, "", []string{"CWE-79"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := fx.findings.Update(ctx, stale); !vulnerability.IsFindingConflict(err) {
		t.Fatalf("an edit of the copy read before the merge: %v, want a conflict", err)
	}
	if f := read(); f.cve != cve {
		t.Fatalf("CVE %q after the merge and a stale edit, want the person's %s", f.cve, cve)
	}

	if !fx.queued(t, aid) {
		t.Fatal("the inherited CVE did not queue the asset")
	}
	fx.drain(t, aid)
	f := read()
	if !f.kev || !f.epss.Valid || f.epss.Float64 != 0.7 || f.feed != "active" || (f.class != "P0" && f.class != "P1") {
		t.Errorf("after the merge: %+v, want KEV, EPSS 0.7, the active feed and P0 or P1", f)
	}
	if !f.capped || !near(f.deadline, time.Now().Add(14*24*time.Hour)) {
		t.Errorf("deadline %v (capped %v), want the known exploited cap of 14 days", f.deadline, f.capped)
	}
}
