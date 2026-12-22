package routes

// Late results applied as observations (docs/architecture/
// sensor-result-binding.md, "Late results"): the sensor that held a lease
// the platform took back sends its results late; they are applied inside
// that run's targets and tool, marked late, audited, and never complete or
// settle the run that replaced it. Every other sender is refused as before.
// Requires DATABASE_URL.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/command"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/sensorresult"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

var _ ingest.LeaseHolderReader = (*postgres.CommandRepository)(nil)

// lostRun creates a subfinder scan of tenantID for root, run by first under
// lease epoch 1, then taken back and claimed again by second (epoch 2),
// through the same column writes a claim makes (the holder trigger records
// each epoch).
func (h *ctlHarness) lostRun(tenantID, first, second, root string) string {
	h.t.Helper()
	ctx := context.Background()
	c, err := h.cmds.Create(ctx, command.CreateInput{TenantID: tenantID, Type: "scan", Priority: "normal",
		Payload: json.RawMessage(fmt.Sprintf(`{"scanner":"subfinder","targets":[%q]}`, root)), ExpiresIn: 3600})
	if err != nil {
		h.t.Fatalf("create command: %v", err)
	}
	for epoch, sid := range []string{first, second} {
		if _, err := h.db.ExecContext(ctx, `
			UPDATE commands SET status = 'running', sensor_id = $2, lease_epoch = $3, acknowledged_at = now(),
			       started_at = now(), lease_expires_at = now() + interval '10 minutes'
			WHERE id = $1`, c.ID.String(), sid, epoch+1); err != nil {
			h.t.Fatalf("claim command: %v", err)
		}
	}
	return c.ID.String()
}

func lateReconBody(root, sub, evil, label string) []byte {
	return []byte(fmt.Sprintf(`{"version":"2.0","metadata":{"id":"01936f4e-7b8c-7d4e-9f00-0123456789ab","generated_at":%q,"channel":"scanner"},`+
		`"tool":{"name":"subfinder","techniques":["easm"]},"assets":[`+
		`{"id":"root","type":"domain_name","value":%q},{"id":"sub","type":"domain_name","value":%q},{"id":"evil","type":"domain_name","value":%q}],`+
		`"findings":[{"type":"misconfiguration","title":"outside the lost run","severity":"high","rule_id":"late-evil-%s","asset_ref":"evil"},`+
		`{"type":"misconfiguration","title":"on the lost run's target","severity":"low","rule_id":"late-sub-%s","asset_ref":"sub"}]}`,
		time.Now().UTC().Format(time.RFC3339), root, sub, evil, label, label))
}

func withQuarantine(svc *ingest.Service, db *postgres.DB) {
	svc.SetResultQuarantine(postgres.NewSensorResultRepository(db), sensorresult.DefaultLimits())
}

func TestLateReports_HolderOfALostLeaseIsAppliedAsObservations(t *testing.T) {
	h := newCtlHarness(t)
	ctx := context.Background()
	a := h.newLimitedSensor(h.tenantID, "late-holder", []string{"subfinder"}, []string{"subdomain"}, 2)
	h.verifyTools(a)
	b := h.newLimitedSensor(h.tenantID, "late-replacer", []string{"subfinder"}, []string{"subdomain"}, 2)
	h.verifyTools(b)
	label := "lt" + shared.NewID().String()[:8]
	root := label + ".example.com"
	sub, evil := "api."+root, label+"-other.example.org"
	cmd := h.lostRun(h.tenantID, a.id, b.id, root)

	var holders int
	if err := h.db.QueryRowContext(ctx, `SELECT count(*) FROM command_lease_holders WHERE command_id = $1 AND tenant_id = $2`,
		cmd, h.tenantID).Scan(&holders); err != nil || holders != 2 {
		t.Fatalf("lease holders on record: %d %v, want one per claim", holders, err)
	}

	rid := newReportID()
	resp, raw := h.putLate(a.key, rid, cmd, 1, lateReconBody(root, sub, evil, label))
	h.want(resp, raw, http.StatusAccepted, "")
	var cmdRef, lateCmd *string
	var lateEpoch *int
	if err := h.db.QueryRowContext(ctx, `SELECT command_id::text, late_command_id::text, late_lease_epoch FROM ingest_reports
		WHERE tenant_id = $1 AND sensor_id = $2 AND report_id = $3`, h.tenantID, a.id, rid).Scan(&cmdRef, &lateCmd, &lateEpoch); err != nil {
		t.Fatal(err)
	}
	if cmdRef != nil || lateCmd == nil || *lateCmd != cmd || lateEpoch == nil || *lateEpoch != 1 {
		t.Fatalf("report binding: command %v, late %v epoch %v; want unbound with late provenance", cmdRef, lateCmd, lateEpoch)
	}

	h.processReportsWith(a.id, withQuarantine)
	if state := h.reportState(a.id, rid); state != string(protov2.StateCompleted) {
		t.Fatalf("late report state %q", state)
	}
	// Inside the lost run's targets: applied.
	if h.assetCount(h.tenantID, root) != 1 || h.assetCount(h.tenantID, sub) != 1 || h.findingsOf(h.tenantID, "late-sub-"+label) != 1 {
		t.Fatal("the late report's items inside the run's targets were not applied")
	}
	// Outside them: held for review with its finding, never applied.
	if h.assetCount(h.tenantID, evil) != 0 || h.findingsAnywhere("late-evil-"+label) != 0 {
		t.Fatal("an item outside the lost run's targets was applied")
	}
	var heldItems, heldFindings int
	if err := h.db.QueryRowContext(ctx, `SELECT count(*), COALESCE(sum(findings_count), 0) FROM sensor_result_quarantine
		WHERE tenant_id = $1 AND sensor_id = $2 AND reason = 'late_run'`, h.tenantID, a.id).Scan(&heldItems, &heldFindings); err != nil {
		t.Fatal(err)
	}
	if heldItems != 1 || heldFindings != 1 {
		t.Fatalf("held %d items / %d findings, want 1/1", heldItems, heldFindings)
	}
	// The replacing run is untouched: still running, held by b under epoch 2.
	var status, holder string
	var epoch int
	var completed *time.Time
	if err := h.db.QueryRowContext(ctx, `SELECT status, sensor_id::text, lease_epoch, completed_at FROM commands WHERE id = $1`,
		cmd).Scan(&status, &holder, &epoch, &completed); err != nil {
		t.Fatal(err)
	}
	if status != "running" || holder != b.id || epoch != 2 || completed != nil {
		t.Fatalf("replacing run changed: %s %s %d %v", status, holder, epoch, completed)
	}
	// Audited with the command, both epochs and the counts.
	deadline := time.Now().Add(5 * time.Second)
	for {
		var stated, current, applied, held string
		err := h.db.QueryRowContext(ctx, `SELECT metadata->>'stated_lease_epoch', metadata->>'lease_epoch',
			metadata->>'findings_applied', metadata->>'findings_held' FROM audit_logs
			WHERE tenant_id = $1 AND action = 'sensor.late_results_applied' AND metadata->>'command_id' = $2`,
			h.tenantID, cmd).Scan(&stated, &current, &applied, &held)
		if err == nil {
			if stated != "1" || current != "2" || applied != "1" || held != "1" {
				t.Fatalf("audit: stated %s current %s applied %s held %s", stated, current, applied, held)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no sensor.late_results_applied audit row: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestLateReports_OnlyTheHolderOfTheStatedEpoch(t *testing.T) {
	h := newCtlHarness(t)
	ctx := context.Background()
	a := h.newLimitedSensor(h.tenantID, "late-a", []string{"subfinder", "semgrep"}, []string{"subdomain", "sast"}, 2)
	h.verifyTools(a)
	b := h.newLimitedSensor(h.tenantID, "late-b", []string{"subfinder"}, []string{"subdomain"}, 2)
	h.verifyTools(b)
	c := h.newLimitedSensor(h.tenantID, "late-c", []string{"subfinder"}, []string{"subdomain"}, 2)
	h.verifyTools(c)
	label := "lo" + shared.NewID().String()[:8]
	root := label + ".example.com"
	cmd := h.lostRun(h.tenantID, a.id, b.id, root)
	body := lateReconBody(root, "api."+root, label+"-x.example.org", label)
	superseded := ingestProblem(string(protov2.ProblemLeaseSuperseded))

	// Another sensor of the tenant forging a's lost lease: refused.
	resp, raw := h.putLate(c.key, newReportID(), cmd, 1, body)
	h.want(resp, raw, http.StatusConflict, superseded)
	// The replacing holder naming a's epoch: refused.
	resp, raw = h.putLate(b.key, newReportID(), cmd, 1, body)
	h.want(resp, raw, http.StatusConflict, superseded)
	// a naming an epoch it never held (b's): refused.
	resp, raw = h.putLate(a.key, newReportID(), cmd, 2, body)
	h.want(resp, raw, http.StatusConflict, superseded)
	// An epoch nobody holds on record (a claim before the holder table).
	gap := h.newCommand(h.tenantID, "")
	h.holdCommand(gap, b.id, 3) // epochs 1 and 2 were never recorded
	resp, raw = h.putLate(a.key, newReportID(), gap, 1, body)
	h.want(resp, raw, http.StatusConflict, superseded)
	// The holder, but a different tool than the run's: refused.
	resp, raw = h.putLate(a.key, newReportID(), cmd, 1, v2Segment("semgrep", "2.0", "late-wrong-tool-"+label))
	h.want(resp, raw, http.StatusUnprocessableEntity, ingestProblem(string(protov2.ProblemToolNotPermitted)))

	// Another tenant's command id: exactly like no header (no oracle), and
	// nothing of that tenant is read or changed.
	other := h.newTenant()
	foreigner := h.newLimitedSensor(other, "late-foreign", []string{"subfinder"}, []string{"subdomain"}, 2)
	h.verifyTools(foreigner)
	foreignB := h.newLimitedSensor(other, "late-foreign-b", []string{"subfinder"}, []string{"subdomain"}, 2)
	foreign := h.lostRun(other, foreigner.id, foreignB.id, "f"+root)
	rid := newReportID()
	resp, raw = h.putLate(a.key, rid, foreign, 1, body)
	h.want(resp, raw, http.StatusAccepted, "")
	var late *string
	if err := h.db.QueryRowContext(ctx, `SELECT late_command_id::text FROM ingest_reports WHERE tenant_id = $1 AND sensor_id = $2 AND report_id = $3`,
		h.tenantID, a.id, rid).Scan(&late); err != nil {
		t.Fatal(err)
	}
	if late != nil {
		t.Fatalf("another tenant's command became late provenance: %s", *late)
	}
	if n := h.findingsAnywhere("late-sub-" + label); n != 0 {
		t.Fatalf("%d findings before processing", n)
	}

	// A late report whose holder record is gone by processing time is
	// dropped (failed, audited), never applied.
	rid = newReportID()
	resp, raw = h.putLate(a.key, rid, cmd, 1, body)
	h.want(resp, raw, http.StatusAccepted, "")
	if _, err := h.db.ExecContext(ctx, `DELETE FROM command_lease_holders WHERE command_id = $1 AND lease_epoch = 1`, cmd); err != nil {
		t.Fatal(err)
	}
	h.processReportsWith(a.id, withQuarantine)
	if state := h.reportState(a.id, rid); state != string(protov2.StateFailed) {
		t.Fatalf("late report without a holder: state %q, want failed", state)
	}
}
