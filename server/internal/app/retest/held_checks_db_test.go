package retest_test

// Re-checks after a fix report follow one set of limits: the reachability
// check that stands in for a template check has the same cooldown and
// in-flight limits, and a check a limit holds back waits in durable_jobs
// (kind finding_recheck) until the retest scheduler runs it.

import (
	"context"
	"fmt"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/finding"
	retestapp "github.com/openctemio/openctem/server/internal/app/retest"
	"github.com/openctemio/openctem/server/internal/app/validation"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// fixReports is the production path of a fix report: the finding actions
// service over the proof-of-fix validator.
type fixReports struct {
	fx      *fixture
	svc     *retestapp.Service
	plain   *validation.RunService
	proof   *retestapp.ProofOfFix
	actions *finding.FindingActionsService
}

func (fx *fixture) fixReports() *fixReports {
	log := logger.NewNop()
	findings, assets := postgres.NewFindingRepository(fx.pg), postgres.NewAssetRepository(fx.pg)
	plain := validation.NewRunService(findings, assets,
		validation.NewCommandDispatcher(postgres.NewCommandRepository(fx.pg), fx.gate(), log),
		validation.DefaultSelector{}, []validation.ExecutorKind{validation.KindSafeCheck}, log)
	svc := fx.service()
	proof := retestapp.NewProofOfFix(svc, plain)
	actions := finding.NewFindingActionsService(findings, nil, nil, assets, nil, fx.db, log)
	actions.SetAutoValidator(proof)
	return &fixReports{fx: fx, svc: svc, plain: plain, proof: proof, actions: actions}
}

func (r *fixReports) report(ids ...shared.ID) int {
	return r.actions.QueueProofOfFix(context.Background(), r.fx.tenant, ids)
}

func (r *fixReports) tick() { r.svc.Tick(context.Background(), nil) }

// plainFinding is a fix_applied finding with no template check: its proof of
// fix is the reachability check.
func (fx *fixture) plainFinding(asset shared.ID) shared.ID {
	id := fx.newFinding(asset, "fix_applied", "rule-1")
	fx.exec(`UPDATE findings SET tool_name = 'burp' WHERE id = $1`, id.String())
	return id
}

// plainFindings spreads n findings over assets, perAsset on each.
func (fx *fixture) plainFindings(n, perAsset int) []shared.ID {
	ids := make([]shared.ID, 0, n)
	var asset shared.ID
	for i := range n {
		if i%perAsset == 0 {
			asset = fx.newAsset(fmt.Sprintf("h%d-%s.example.com", i, shared.NewID().String()[24:]))
		}
		ids = append(ids, fx.plainFinding(asset))
	}
	return ids
}

func (fx *fixture) rows(q string, args ...any) int {
	fx.t.Helper()
	var n int
	if err := fx.db.QueryRowContext(context.Background(), q, args...).Scan(&n); err != nil {
		fx.t.Fatalf("%s: %v", q, err)
	}
	return n
}

func (fx *fixture) checks() int {
	return fx.rows(`SELECT count(*) FROM commands WHERE tenant_id = $1 AND type = 'validate'`, fx.tenant.String())
}

func (fx *fixture) checksOf(f shared.ID) int {
	return fx.rows(`SELECT count(*) FROM commands WHERE tenant_id = $1 AND payload->>'finding_id' = $2`, fx.tenant.String(), f.String())
}

func (fx *fixture) waiting() int {
	return fx.rows(`SELECT count(*) FROM durable_jobs WHERE tenant_id = $1 AND kind = 'finding_recheck'`, fx.tenant.String())
}

// later moves everything an hour into the past and finishes the checks: the
// cooldown is over, nothing is in flight, the waiting rows are due.
func (fx *fixture) later() {
	fx.exec(`UPDATE commands SET created_at = created_at - interval '1 hour', status = 'completed', completed_at = NOW()
		WHERE tenant_id = $1`, fx.tenant.String())
	fx.exec(`UPDATE finding_retests SET created_at = created_at - interval '1 hour', deadline_at = deadline_at - interval '1 hour'
		WHERE tenant_id = $1`, fx.tenant.String())
	fx.exec(`UPDATE durable_jobs SET created_at = created_at - interval '1 hour', next_attempt_at = NOW() - interval '1 second'
		WHERE tenant_id = $1`, fx.tenant.String())
}

func TestRetestDB_FixReportsStayWithinTheOrganizationLimit(t *testing.T) {
	fx, other := newFixture(t), newFixture(t)
	r := fx.fixReports()

	queued := r.report(fx.plainFindings(300, 3)...)
	if queued != retestapp.MaxPendingAuto || fx.checks() != retestapp.MaxPendingAuto {
		t.Fatalf("300 fix reports: queued %d, checks %d, want %d", queued, fx.checks(), retestapp.MaxPendingAuto)
	}
	if n := fx.waiting(); n != 300-retestapp.MaxPendingAuto {
		t.Errorf("waiting = %d, want %d", n, 300-retestapp.MaxPendingAuto)
	}
	// The other organization has its own limit.
	if n := other.fixReports().report(other.plainFindings(5, 1)...); n != 5 || other.waiting() != 0 {
		t.Errorf("other organization: queued %d, waiting %d, want 5 and 0", n, other.waiting())
	}
}

func TestRetestDB_FixReportCooldown(t *testing.T) {
	fx := newFixture(t)
	r := fx.fixReports()
	f := fx.plainFinding(fx.asset)
	if n := r.report(f); n != 1 {
		t.Fatalf("first report queued %d", n)
	}
	if n := r.report(f); n != 0 || fx.checks() != 1 || fx.waiting() != 1 {
		t.Fatalf("second report: queued %d, checks %d, waiting %d, want 0, 1, 1", n, fx.checks(), fx.waiting())
	}
}

func TestRetestDB_FixReportAssetLimitThenCheckedLater(t *testing.T) {
	fx := newFixture(t)
	r := fx.fixReports()
	ids := fx.plainFindings(5, 5)
	if n := r.report(ids...); n != retestapp.MaxPendingPerAsset || fx.waiting() != 2 {
		t.Fatalf("queued %d, waiting %d, want %d and 2", n, fx.waiting(), retestapp.MaxPendingPerAsset)
	}
	// Nothing is free yet.
	r.tick()
	if fx.checks() != 3 || fx.waiting() != 2 {
		t.Fatalf("early pass: checks %d, waiting %d", fx.checks(), fx.waiting())
	}
	fx.later()
	r.tick()
	if fx.checks() != 5 || fx.waiting() != 0 {
		t.Fatalf("later pass: checks %d, waiting %d, want 5 and 0", fx.checks(), fx.waiting())
	}
	for _, id := range ids {
		if n := fx.checksOf(id); n != 1 {
			t.Errorf("finding %s checked %d times, want once", id, n)
		}
	}
}

func TestRetestDB_WaitingChecksRunOldestFirst(t *testing.T) {
	fx := newFixture(t)
	r := fx.fixReports()
	ids := fx.plainFindings(retestapp.MaxPendingAuto+6, 1)
	r.report(ids...)
	held := ids[retestapp.MaxPendingAuto:]
	fx.later()
	// The later in the list, the older the report.
	for i, id := range held {
		fx.exec(`UPDATE durable_jobs SET created_at = created_at - make_interval(mins => $2) WHERE subject_id = $1`, id.String(), i)
	}
	// Room for three only.
	fx.exec(`UPDATE commands SET status = 'pending', created_at = NOW() - interval '20 minutes' WHERE id IN (
		SELECT id FROM commands WHERE tenant_id = $1 LIMIT $2)`, fx.tenant.String(), retestapp.MaxPendingAuto-3)
	r.tick()
	for i, id := range held {
		want := 0
		if i >= 3 {
			want = 1
		}
		if n := fx.checksOf(id); n != want {
			t.Errorf("held %d: checked %d times, want %d", i, n, want)
		}
	}
	if fx.waiting() != 3 {
		t.Errorf("waiting = %d, want 3", fx.waiting())
	}
}

func TestRetestDB_WaitingCheckEnds(t *testing.T) {
	cases := map[string]func(fx *fixture, r *fixReports, f shared.ID){
		"the finding left fix_applied": func(fx *fixture, _ *fixReports, f shared.ID) {
			fx.exec(`UPDATE findings SET status = 'in_progress' WHERE id = $1`, f.String())
		},
		"the scope no longer allows the target": func(fx *fixture, _ *fixReports, _ shared.ID) {
			fx.exec(`DELETE FROM scope_targets WHERE tenant_id = $1`, fx.tenant.String())
		},
		"a check ran meanwhile": func(fx *fixture, r *fixReports, f shared.ID) {
			if _, err := r.plain.ValidateFinding(context.Background(), fx.tenant, f); err != nil {
				fx.t.Fatal(err)
			}
		},
		"the finding was deleted": func(fx *fixture, _ *fixReports, f shared.ID) {
			fx.exec(`DELETE FROM findings WHERE id = $1`, f.String())
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			fx := newFixture(t)
			r := fx.fixReports()
			ids := fx.plainFindings(4, 4)
			r.report(ids...)
			if fx.waiting() != 1 {
				t.Fatalf("waiting = %d, want 1", fx.waiting())
			}
			fx.later()
			change(fx, r, ids[3])
			before := fx.checks()
			r.tick()
			if fx.waiting() != 0 || fx.checks() != before {
				t.Errorf("waiting = %d, new checks = %d, want 0 and 0", fx.waiting(), fx.checks()-before)
			}
		})
	}
}

// A report that waited too long ends, and the finding says it was not checked.
func TestRetestDB_WaitingCheckGivesUp(t *testing.T) {
	fx := newFixture(t)
	r := fx.fixReports()
	ids := fx.plainFindings(4, 4)
	r.report(ids...)
	fx.later()
	fx.exec(`UPDATE durable_jobs SET created_at = NOW() - interval '4 days' WHERE tenant_id = $1`, fx.tenant.String())
	r.tick()
	if fx.waiting() != 0 || fx.checks() != 3 {
		t.Fatalf("waiting %d, checks %d, want 0 and 3", fx.waiting(), fx.checks())
	}
	var reason string
	if err := fx.db.QueryRowContext(context.Background(), `SELECT changes->>'reason' FROM finding_activities
		WHERE tenant_id = $1 AND finding_id = $2 AND activity_type = 'retest_completed'`,
		fx.tenant.String(), ids[3].String()).Scan(&reason); err != nil {
		t.Fatalf("not-checked activity: %v", err)
	}
	if reason == "" {
		t.Error("activity has no reason")
	}
}

// A template check a limit refuses waits the same way.
func TestRetestDB_RefusedTemplateCheckWaits(t *testing.T) {
	fx := newFixture(t)
	r := fx.fixReports()
	ids := make([]shared.ID, 0, 5)
	for i := range 5 {
		ids = append(ids, fx.newFinding(fx.asset, "fix_applied", fmt.Sprintf("tpl-%d", i)))
	}
	if n := r.report(ids...); n != retestapp.MaxPendingPerAsset || fx.waiting() != 2 {
		t.Fatalf("queued %d, waiting %d, want %d and 2", n, fx.waiting(), retestapp.MaxPendingPerAsset)
	}
	fx.later()
	r.tick()
	if n := fx.rows(`SELECT count(*) FROM finding_retests WHERE tenant_id = $1`, fx.tenant.String()); n != 5 || fx.waiting() != 0 {
		t.Fatalf("retests %d, waiting %d, want 5 and 0", n, fx.waiting())
	}
}

// A report naming another organization's finding leaves nothing waiting.
func TestRetestDB_WaitingCheckIsTenantScoped(t *testing.T) {
	fx, other := newFixture(t), newFixture(t)
	f := fx.plainFinding(fx.asset)
	r := other.fixReports()
	if n := r.report(f); n != 0 || other.waiting() != 0 || fx.waiting() != 0 || fx.checks() != 0 || other.checks() != 0 {
		t.Fatalf("queued %d, waiting %d/%d, checks %d/%d", n, other.waiting(), fx.waiting(), other.checks(), fx.checks())
	}
}
