package postgres

import (
	"context"
	"testing"
	"time"

	threatalertapp "github.com/openctemio/openctem/server/internal/app/threatalert"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Silent events (RFC-117, "Silent events"): a KEV removal re-plans the
// open alert of the CVE at once (it drops the KEV mark and sends nothing),
// never counts as the alert's last event, and never opens an alert for a
// CVE outside the active window. Requires DATABASE_URL.
func TestThreatAlertsSilentEvents_DB(t *testing.T) {
	db, pdb := openBatchDedupDB(t)
	ctx := context.Background()
	reset := `DELETE FROM threat_alert_queue; DELETE FROM threat_alerts WHERE vuln_id LIKE 'CVE-2082-%'; DELETE FROM findings WHERE cve_id LIKE 'CVE-2082-%';
		DELETE FROM vuln_events WHERE vuln_id LIKE 'CVE-2082-%'; DELETE FROM vuln_event_cursors WHERE name = 'planner';
		DELETE FROM kev_catalog WHERE cve_id LIKE 'CVE-2082-%'; DELETE FROM cve_records WHERE cve_id LIKE 'CVE-2082-%'`
	mustExec(t, db, reset)
	t.Cleanup(func() { _, _ = db.ExecContext(context.Background(), reset) })

	A := seedBatchTenant(t, db)
	now := time.Now().UTC()
	clock := time.Date(now.Year(), now.Month(), now.Day(), 3, 0, 0, 0, time.UTC)
	mustExec(t, db, `INSERT INTO threat_alert_tenant_state (tenant_id, baseline_at)
		SELECT id, now() FROM tenants FOR KEY SHARE ON CONFLICT (tenant_id) DO NOTHING`)

	open, old := "CVE-2082-0001", "CVE-2082-0002"
	for _, c := range []string{open, old} {
		mustExec(t, db, `INSERT INTO cve_records (cve_id, status, severity, published_at) VALUES ($1, 'Analyzed', 'critical', now() - interval '400 days')`, c)
		host := shared.NewID()
		mustExec(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type, exposure) VALUES ($1, $2, $3, 'host', 'public')`,
			host.String(), A.String(), c+".example.com")
		mustExec(t, db, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, cve_id, confidence)
			VALUES ($1, $2, $3, 'sca', 'test', 'm', 'critical', $4, 'new', $5, 100)`,
			shared.NewID().String(), A.String(), host.String(), shared.NewID().String(), c)
	}
	// The open CVE was just added to KEV; the old one was added long ago
	// (outside the 90-day window).
	mustExec(t, db, `INSERT INTO kev_catalog (cve_id, vulnerability_name, date_added) VALUES ($1, 'x', $2::date), ($3, 'y', $4::date)`,
		open, clock, old, clock.Add(-400*24*time.Hour))
	mustExec(t, db, `INSERT INTO vuln_events (vuln_id, kind, at) VALUES ($1, 'kev_added', $2)`, open, clock.Add(-time.Hour))

	repo := NewThreatAlertRepository(pdb)
	box := &recordingOutbox{}
	planner := threatalertapp.NewPlanner(repo, NewTenantRepository(pdb), logger.NewNop())
	planner.SetSinks(box, nil, nil, nil, nil, "https://console.example.com")
	threatalertapp.SetClockForTest(planner, func() time.Time { return clock })
	run := func() {
		t.Helper()
		if _, err := planner.Run(ctx, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	run() // sets the planner cursor after the events above
	if err := planner.QueueVulns(ctx, A, []string{open, old}); err != nil {
		t.Fatal(err)
	}
	run()
	a, err := repo.AlertByVuln(ctx, A, open)
	if err != nil || a == nil || !a.InKEV {
		t.Fatalf("alert of the KEV CVE: %+v %v", a, err)
	}
	if b, _ := repo.AlertByVuln(ctx, A, old); b != nil {
		t.Fatal("an alert opened for a CVE outside the active window")
	}
	sent := len(box.all(A))

	// CISA removes both entries: silent events, written after the cursor.
	mustExec(t, db, `DELETE FROM kev_catalog WHERE cve_id IN ($1, $2)`, open, old)
	mustExec(t, db, `INSERT INTO vuln_events (vuln_id, kind, at) VALUES ($1, 'kev_removed', $3), ($2, 'kev_removed', $3)`,
		open, old, clock.Add(time.Minute))
	run()
	a, err = repo.AlertByVuln(ctx, A, open)
	if err != nil || a == nil {
		t.Fatalf("alert: %v %v", a, err)
	}
	if a.InKEV || !a.State.IsOpen() {
		t.Fatalf("after the KEV removal: in KEV %v, state %s", a.InKEV, a.State)
	}
	if a.LastEventKind != "kev_added" {
		t.Fatalf("a silent event became the alert's last event: %s", a.LastEventKind)
	}
	if b, _ := repo.AlertByVuln(ctx, A, old); b != nil {
		t.Fatal("a silent event opened an alert")
	}
	if got := len(box.all(A)); got != sent {
		t.Fatalf("a silent event sent %d messages", got-sent)
	}

	// Rejected by mistake, then published again: the alert the rejection
	// closed reopens while its host is affected.
	mustExec(t, db, `UPDATE cve_records SET status = 'Rejected' WHERE cve_id = $1`, open)
	mustExec(t, db, `INSERT INTO vuln_events (vuln_id, kind, at) VALUES ($1, 'rejected', $2)`, open, clock.Add(2*time.Minute))
	run()
	if a, err = repo.AlertByVuln(ctx, A, open); err != nil || a == nil || a.State.IsOpen() || a.StateReason != "rejected_upstream" {
		t.Fatalf("after the rejection: %+v %v", a, err)
	}
	mustExec(t, db, `UPDATE cve_records SET status = 'Analyzed' WHERE cve_id = $1`, open)
	mustExec(t, db, `INSERT INTO vuln_events (vuln_id, kind, at) VALUES ($1, 'unrejected', $2)`, open, clock.Add(3*time.Minute))
	run()
	if a, err = repo.AlertByVuln(ctx, A, open); err != nil || a == nil || !a.State.IsOpen() {
		t.Fatalf("published again, the alert did not reopen: %+v %v", a, err)
	}
}
