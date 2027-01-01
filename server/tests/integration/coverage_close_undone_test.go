package integration

import (
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
)

// A finding whose automatic close was undone is not closed again by a run
// that cannot say it ran the check: one miss proved nothing the last time.

const closeUndoneApp = "https://app.example.com"

// closeUndoneRun runs the check once more; runLog "" is a sensor that sends
// none, found says the run reported the finding.
func closeUndoneRun(t *testing.T, r *v2Rig, tn v2Tenant, runLog string, found bool) {
	t.Helper()
	cmd := r.checksCommand(tn, "", nil, nil, nil, closeUndoneApp)
	if runLog != "" {
		if _, err := r.db.ExecContext(t.Context(), `UPDATE commands SET result = result || jsonb_build_object('metadata', jsonb_build_object('run_log', $2::jsonb)) WHERE id = $1`,
			cmd.String(), runLog); err != nil {
			t.Fatal(err)
		}
	}
	var assets, findings map[string]string
	if found {
		assets, findings = map[string]string{"a": closeUndoneApp}, map[string]string{"high-template": "a"}
	}
	r.sendChecks(tn, cmd, ctis.CoverageFull, assets, findings)
	r.svc.SetCoverageAutoResolve(ingest.CoverageAutoResolveEnforce, ingest.DefaultBlindingGuard())
	if out := r.svc.EvaluateCommandCoverage(t.Context(), tn.tenant, cmd); out.Reason != "eligible" {
		t.Fatalf("the run was not judged: %s", out.Reason)
	}
	r.svc.SetCoverageAutoResolve(ingest.CoverageAutoResolveOff, ingest.DefaultBlindingGuard())
}

func closeUndoneStatus(t *testing.T, r *v2Rig, tn v2Tenant) string {
	t.Helper()
	status, _ := r.checksStatus(tn, "high-template")
	return status
}

// seenAgain leaves the organization with an open finding that was closed by a
// run's silence and reported again.
func seenAgain(t *testing.T, r *v2Rig) v2Tenant {
	t.Helper()
	tn := r.newTenant("nuclei")
	closeUndoneRun(t, r, tn, "", true)
	closeUndoneRun(t, r, tn, "", false)
	if s := closeUndoneStatus(t, r, tn); s != "resolved" {
		t.Fatalf("first miss: status %s, want resolved", s)
	}
	// A report observed before a close does not reopen it: the close here is
	// an hour older than the next report.
	if _, err := r.db.ExecContext(t.Context(), `UPDATE findings SET resolved_at = resolved_at - INTERVAL '1 hour' WHERE tenant_id = $1`,
		tn.tenant.String()); err != nil {
		t.Fatal(err)
	}
	closeUndoneRun(t, r, tn, "", true)
	if s := closeUndoneStatus(t, r, tn); s == "resolved" {
		t.Fatal("the finding did not reopen")
	}
	return tn
}

func closeUndoneNotes(t *testing.T, r *v2Rig, tn v2Tenant) (n int) {
	t.Helper()
	if err := r.db.QueryRowContext(t.Context(), `SELECT count(*) FROM finding_activities WHERE tenant_id = $1 AND source = 'close_undone'`,
		tn.tenant.String()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestSeenAgainFindingNotClosedByOneMiss_DB(t *testing.T) {
	r, _ := newBindingV2Rig(t)
	r.svc.SetCoverageAutoResolve(ingest.CoverageAutoResolveOff, ingest.DefaultBlindingGuard())
	tn := seenAgain(t, r)
	// Another organization, one miss, no undone close: it closes as before.
	other := r.newTenant("nuclei")
	closeUndoneRun(t, r, other, "", true)

	closeUndoneRun(t, r, tn, "", false)
	if s := closeUndoneStatus(t, r, tn); s == "resolved" {
		t.Fatal("a finding whose close was undone closed again on one miss")
	}
	if n := closeUndoneNotes(t, r, tn); n != 1 {
		t.Errorf("%d timeline entries, want 1", n)
	}
	if s := closeUndoneStatus(t, r, other); s == "resolved" || closeUndoneNotes(t, r, other) != 0 {
		t.Errorf("the other organization was touched: status %s", s)
	}

	// Thirty days later the ordinary rule applies again.
	if _, err := r.db.ExecContext(t.Context(), `UPDATE finding_activities SET created_at = created_at - INTERVAL '31 days' WHERE tenant_id = $1`,
		tn.tenant.String()); err != nil {
		t.Fatal(err)
	}
	closeUndoneRun(t, r, tn, "", false)
	if s := closeUndoneStatus(t, r, tn); s != "resolved" {
		t.Errorf("after 30 days: status %s, want resolved", s)
	}
}

func TestSeenAgainFindingClosedWhenCheckAnswered_DB(t *testing.T) {
	r, _ := newBindingV2Rig(t)
	r.svc.SetCoverageAutoResolve(ingest.CoverageAutoResolveOff, ingest.DefaultBlindingGuard())
	tn := seenAgain(t, r)
	closeUndoneRun(t, r, tn, `{"checks":["high-template"],"checks_not_run":[]}`, false)
	if s := closeUndoneStatus(t, r, tn); s != "resolved" {
		t.Errorf("status %s, want resolved: the run names the check as run", s)
	}
}

func TestFirstMissStillCloses_DB(t *testing.T) {
	r, _ := newBindingV2Rig(t)
	r.svc.SetCoverageAutoResolve(ingest.CoverageAutoResolveOff, ingest.DefaultBlindingGuard())
	tn := r.newTenant("nuclei")
	closeUndoneRun(t, r, tn, "", true)
	closeUndoneRun(t, r, tn, "", false)
	if s := closeUndoneStatus(t, r, tn); s != "resolved" {
		t.Errorf("status %s, want resolved", s)
	}
}
