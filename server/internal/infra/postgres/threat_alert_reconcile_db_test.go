package postgres

import (
	"context"
	"testing"
	"time"

	threatalertapp "github.com/openctemio/openctem/server/internal/app/threatalert"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/threatalert"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Alerts stay current without a new public event (RFC-117, "Keeping alerts
// current"): a finding change or an asset change queues the alerts it
// touches (and only its own organization's), an alert with no host left
// closes with the reason its hosts left for and keeps them, the digest
// counts fixed apart from the other closes, and the periodic re-plan
// refreshes open alerts (a KEV removal) once per six hours. Requires
// DATABASE_URL.
//
//nolint:gocyclo,cyclop,maintidx // one scenario, step by step
func TestThreatAlertsReconcile_DB(t *testing.T) {
	db, pdb := openBatchDedupDB(t)
	ctx := context.Background()
	reset := `DELETE FROM threat_alert_queue; DELETE FROM threat_alerts WHERE vuln_id LIKE 'CVE-2081-%';
		DELETE FROM findings WHERE cve_id LIKE 'CVE-2081-%';
		DELETE FROM vuln_events WHERE vuln_id LIKE 'CVE-2081-%'; DELETE FROM vuln_event_cursors WHERE name = 'planner';
		DELETE FROM kev_catalog WHERE cve_id LIKE 'CVE-2081-%'; DELETE FROM cve_records WHERE cve_id LIKE 'CVE-2081-%'`
	mustExec(t, db, reset)
	t.Cleanup(func() { _, _ = db.ExecContext(context.Background(), reset) })

	A, B := seedBatchTenant(t, db), seedBatchTenant(t, db)
	now := time.Now().UTC()
	clock := time.Date(now.Year(), now.Month(), now.Day(), 3, 0, 0, 0, time.UTC) // before the digest hour
	// Every organization counts as baselined and freshly re-planned, so the
	// sweeps of this test reach only what it sets up.
	mustExec(t, db, `INSERT INTO threat_alert_tenant_state (tenant_id, baseline_at, reconciled_at)
		SELECT id, now(), now() FROM tenants FOR KEY SHARE ON CONFLICT (tenant_id) DO UPDATE SET reconciled_at = now()`)

	asset := func(tenant shared.ID, name string) shared.ID {
		t.Helper()
		id := shared.NewID()
		mustExec(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, $3, 'host', 'public', 'high')`,
			id.String(), tenant.String(), name)
		return id
	}
	finding := func(tenant, assetID shared.ID, cve string) shared.ID {
		t.Helper()
		id := shared.NewID()
		mustExec(t, db, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, cve_id, confidence)
			VALUES ($1, $2, $3, 'sca', 'test', 'm', 'critical', $4, 'new', $5, 100)`,
			id.String(), tenant.String(), assetID.String(), shared.NewID().String(), cve)
		return id
	}
	queued := func(tenant shared.ID) map[string]bool {
		t.Helper()
		rows, err := db.QueryContext(ctx, `SELECT vuln_id FROM threat_alert_queue WHERE tenant_id = $1`, tenant.String())
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]bool{}
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				t.Fatal(err)
			}
			out[v] = true
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	alert := func(tenant shared.ID, cve string) *threatalert.Alert {
		t.Helper()
		a, err := NewThreatAlertRepository(pdb).AlertByVuln(ctx, tenant, cve)
		if err != nil || a == nil {
			t.Fatalf("alert %s: %v %v", cve, a, err)
		}
		return a
	}
	heldHosts := func(a *threatalert.Alert) int {
		t.Helper()
		var n int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM threat_alert_assets WHERE tenant_id = $1 AND alert_id = $2`,
			a.TenantID.String(), a.ID.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	repo := NewThreatAlertRepository(pdb)
	planner := threatalertapp.NewPlanner(repo, NewTenantRepository(pdb), logger.NewNop())
	planner.SetSinks(&recordingOutbox{}, nil, nil, nil, nil, "https://console.example.com")
	threatalertapp.SetClockForTest(planner, func() time.Time { return clock })
	run := func() threatalertapp.Stats {
		t.Helper()
		st, err := planner.Run(ctx, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}

	// One alert per close reason, plus one for the periodic re-plan, each
	// on its own CVE with a recent event.
	cves := []string{"CVE-2081-0001", "CVE-2081-0002", "CVE-2081-0003", "CVE-2081-0004", "CVE-2081-0005", "CVE-2081-0006"}
	for _, c := range cves {
		mustExec(t, db, `INSERT INTO cve_records (cve_id, status, severity, published_at) VALUES ($1, 'Analyzed', 'critical', now())`, c)
		mustExec(t, db, `INSERT INTO vuln_events (vuln_id, kind, at) VALUES ($1, 'published', $2)`, c, clock.Add(-time.Hour))
	}
	mustExec(t, db, `INSERT INTO kev_catalog (cve_id, vulnerability_name, date_added, known_ransomware_campaign_use) VALUES ('CVE-2081-0006', 'x', $1::date, 'Unknown')`, clock)
	hFixed, hGone, hScope, hFP, hDeleted, hKEV := asset(A, "fixed.example.com"), asset(A, "gone.example.com"),
		asset(A, "scope.example.com"), asset(A, "fp.example.com"), asset(A, "deleted.example.com"), asset(A, "kev.example.com")
	fFixed := finding(A, hFixed, cves[0])
	finding(A, hGone, cves[1])
	fScope := finding(A, hScope, cves[2])
	fFP := finding(A, hFP, cves[3])
	finding(A, hDeleted, cves[4])
	finding(A, hKEV, cves[5])
	hB := asset(B, "other-org.example.com")
	fB := finding(B, hB, cves[0])
	if err := planner.QueueVulns(ctx, A, cves); err != nil {
		t.Fatal(err)
	}
	if err := planner.QueueVulns(ctx, B, cves[:1]); err != nil {
		t.Fatal(err)
	}
	run()
	for _, c := range cves {
		if a := alert(A, c); !a.State.IsOpen() || a.Confirmed != 1 {
			t.Fatalf("%s not open on one host: %+v", c, a)
		}
	}
	if a := alert(A, cves[5]); !a.InKEV {
		t.Fatal("the KEV alert is not marked KEV")
	}

	// --- 1. Finding and asset changes queue their alerts, in their own
	// organization only.
	mustExec(t, db, `UPDATE findings SET status = 'resolved', closure_reason = 'fixed', verification = 'none' WHERE tenant_id = $1 AND id = $2`,
		A.String(), fFixed.String())
	mustExec(t, db, `UPDATE assets SET status = 'archived' WHERE tenant_id = $1 AND id = $2`, A.String(), hGone.String())
	mustExec(t, db, `UPDATE findings SET status = 'resolved', closure_reason = 'out_of_scope', verification = 'none' WHERE tenant_id = $1 AND id = $2`,
		A.String(), fScope.String())
	mustExec(t, db, `UPDATE findings SET status = 'false_positive', closure_reason = 'detection_error' WHERE tenant_id = $1 AND id = $2`,
		A.String(), fFP.String())
	mustExec(t, db, `DELETE FROM findings WHERE tenant_id = $1 AND asset_id = $2`, A.String(), hDeleted.String())
	mustExec(t, db, `DELETE FROM assets WHERE tenant_id = $1 AND id = $2`, A.String(), hDeleted.String())
	q := queued(A)
	for _, c := range cves[:5] {
		if !q[c] {
			t.Fatalf("%s not queued after its finding or host changed: %v", c, q)
		}
	}
	if q[cves[5]] {
		t.Fatal("an alert nothing touched was queued")
	}
	if len(queued(B)) != 0 {
		t.Fatalf("organization A's changes queued organization B: %v", queued(B))
	}
	// An unrelated update of a finding (no status change) queues nothing.
	mustExec(t, db, `DELETE FROM threat_alert_queue WHERE tenant_id = $1`, B.String())
	mustExec(t, db, `UPDATE findings SET message = 'm2' WHERE tenant_id = $1 AND id = $2`, B.String(), fB.String())
	if len(queued(B)) != 0 {
		t.Fatal("a finding update without a status change queued its alert")
	}

	// --- 2. Each alert closes with the reason its host left for and keeps
	// the host it held.
	st := run()
	want := map[string]string{cves[0]: threatalert.ReasonFixed, cves[1]: threatalert.ReasonAssetGone,
		cves[2]: threatalert.ReasonOutOfScope, cves[3]: threatalert.ReasonNoLongerMatches, cves[4]: threatalert.ReasonAssetGone}
	for c, reason := range want {
		a := alert(A, c)
		if a.State != threatalert.StateResolved || a.StateReason != reason {
			t.Errorf("%s closed as %s/%s, want resolved/%s", c, a.State, a.StateReason, reason)
		}
		if a.ResolvedAt == nil || !a.DigestPending {
			t.Errorf("%s: resolved_at %v, digest pending %v", c, a.ResolvedAt, a.DigestPending)
		}
		if c != cves[4] && heldHosts(a) != 1 {
			t.Errorf("%s lost the host it held when it closed", c)
		}
	}
	if st.ClosedTotal() != 5 || st.Closed[threatalert.ReasonAssetGone] != 2 || st.Closed[threatalert.ReasonFixed] != 1 {
		t.Fatalf("run closed %v", st.Closed)
	}
	if a := alert(B, cves[0]); !a.State.IsOpen() {
		t.Fatal("organization B's alert closed with A's fix")
	}

	// --- 3. The digest counts the fix apart from the other closes.
	d, err := repo.DigestSummary(ctx, A, clock.Add(-24*time.Hour), nil)
	if err != nil {
		t.Fatal(err)
	}
	// The deleted host's alert holds no host, so it is not in a list
	// counted over hosts.
	if d.Resolved != 4 || d.Fixed != 1 {
		t.Fatalf("digest closed %d, fixed %d; want 4 and 1", d.Resolved, d.Fixed)
	}

	// --- 4. A closed alert reopens when its host comes back.
	mustExec(t, db, `UPDATE assets SET status = 'active' WHERE tenant_id = $1 AND id = $2`, A.String(), hGone.String())
	if !queued(A)[cves[1]] {
		t.Fatal("restoring a host did not queue its closed alert")
	}
	run()
	if a := alert(A, cves[1]); a.State != threatalert.StateNew || a.StateReason != "" {
		t.Fatalf("restored host: alert %s/%s, want new", a.State, a.StateReason)
	}

	// --- 5. The periodic re-plan: a KEV removal (no event, no trigger)
	// reaches the open alert once the organization is due, and only once.
	mustExec(t, db, `DELETE FROM kev_catalog WHERE cve_id = $1`, cves[5])
	if st := run(); st.Reconciled != 0 {
		t.Fatalf("re-planned %d alerts before the organization was due", st.Reconciled)
	}
	if a := alert(A, cves[5]); !a.InKEV {
		t.Fatal("the alert changed before a re-plan")
	}
	mustExec(t, db, `UPDATE threat_alert_tenant_state SET reconciled_at = $2 WHERE tenant_id = $1`,
		A.String(), clock.Add(-threatalertapp.ReconcileEvery-time.Minute))
	st = run()
	if st.Reconciled != 2 { // A's open alerts: the KEV one and the reopened one; never B's
		t.Fatalf("re-planned %d alerts, want A's 2 open ones", st.Reconciled)
	}
	if a := alert(A, cves[5]); a.InKEV {
		t.Fatal("the re-plan kept the KEV mark after the KEV entry was removed")
	}
	if st := run(); st.Reconciled != 0 {
		t.Fatalf("re-planned again within six hours: %d", st.Reconciled)
	}
	var reconciled time.Time
	if err := db.QueryRowContext(ctx, `SELECT reconciled_at FROM threat_alert_tenant_state WHERE tenant_id = $1`, A.String()).Scan(&reconciled); err != nil {
		t.Fatal(err)
	}
	if !reconciled.Equal(clock) {
		t.Fatalf("reconciled_at %v, want the run's clock %v", reconciled, clock)
	}
}
