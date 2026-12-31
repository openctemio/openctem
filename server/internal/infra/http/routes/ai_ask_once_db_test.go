package routes

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	aicheckapp "github.com/openctemio/openctem/server/internal/app/aicheck"
	aitriage "github.com/openctemio/openctem/server/internal/app/aitriage"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type askOnce struct {
	*aiCheckHarness
	q       *postgres.AIWorkQueue
	checks  *postgres.AIChecks
	org     string
	f, a    []string
	starter policyUser
	other   policyUser
}

func newAskOnce(t *testing.T) *askOnce {
	o := &askOnce{}
	d := &takesAll{}
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		log := logger.NewNop()
		aiCheckHandlers(hs, db, d)
		o.q, o.checks = postgres.NewAIWorkQueue(db), postgres.NewAIChecks(db)
		svc := aitriage.NewAITriageService(postgres.NewAITriageRepository(db), postgres.NewFindingRepository(db),
			postgres.NewTenantRepository(db), nil, nil, config.AITriageConfig{}, log)
		svc.SetDataScope(reachScopes(db))
		svc.SetAISettingsRepository(postgres.NewTenantAISettingsRepository(db))
		svc.SetAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log))
		svc.SetQueue(o.q, func() {})
		hs.AITriage = handler.NewAITriageHandler(svc, log)
		hs.AITriage.SetWorks(hs.AICheck)
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	o.aiCheckHarness = &aiCheckHarness{authzPolicyHarness: newChangeAuditHarness(t), decider: d}
	o.org = o.tenant()
	o.exec(`INSERT INTO tenant_ai_settings (tenant_id, source, provider, base_url, model, enabled_at, enabled_by)
		VALUES ($1, 'own', 'openai_compatible', 'https://1.1.1.1/v1', 'local', now(), 'admin')`, o.org)
	o.t.Cleanup(func() {
		_, _ = o.db.ExecContext(context.Background(), `DELETE FROM tenant_ai_settings WHERE tenant_id = $1`, o.org)
	})
	for range 3 {
		f, a := o.scopedFinding(o.org)
		o.f, o.a = append(o.f, f), append(o.a, a)
	}
	o.starter, o.other = o.person(o.org, o.a, checkPerms...), o.person(o.org, o.a, checkPerms...)
	return o
}

// work is a large AI work that runs, with the findings waiting to be asked.
func (o *askOnce) work(findings ...string) string {
	o.t.Helper()
	id := o.start(o.starter, findings...)
	for _, f := range findings {
		q := shared.NewID().String()
		o.exec(`INSERT INTO ai_check_questions (id, check_id, tenant_id, key, place) VALUES ($1, $2, $3, $4, 0)`, q, id, o.org, f)
		o.exec(`UPDATE ai_check_findings SET question_id = $3 WHERE check_id = $1 AND finding_id = $2`, id, f, q)
	}
	o.exec(`UPDATE ai_checks SET state = 'running' WHERE id = $1`, id)
	return id
}

func (o *askOnce) runs(finding string, want int) {
	o.t.Helper()
	if n := o.count(`SELECT count(*) FROM ai_triage_results WHERE finding_id = $1`, finding); n != want {
		o.t.Fatalf("%d questions for the finding, want %d", n, want)
	}
}

func (o *askOnce) press(u policyUser, finding string, status int) string {
	o.t.Helper()
	return o.expect(u, http.MethodPost, "/api/v1/findings/"+finding+"/ai-triage", `{}`, status)
}

func TestAIAskOnce_OneFindingInAWork_DB(t *testing.T) {
	o := newAskOnce(t)
	id := o.work(o.f[0])
	admin := o.member(o.org, "admin")
	for name, u := range map[string]policyUser{"who started it": o.starter, "an administrator": admin} {
		body := o.press(u, o.f[0], http.StatusOK)
		if !strings.Contains(body, `"status":"with_ai"`) || !strings.Contains(body, `"work_id":"`+id+`"`) || strings.Contains(body, `"job_id":"0`) {
			t.Fatalf("%s: %s", name, body)
		}
	}
	// Somebody who may not open the work: only that AI has it.
	noRead := o.member(o.org, "viewer")
	o.exec(`DELETE FROM user_roles WHERE user_id = $1 AND tenant_id = $2`, noRead.id, o.org)
	o.grantCustomRole(&noRead, o.org, "findings:read", "findings:write", "ai_triage:trigger")
	for _, a := range o.a {
		o.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id) VALUES ($1, $2, $3)`, noRead.id, o.org, a)
	}
	for name, u := range map[string]policyUser{"a colleague": o.other, "without ai_triage:read": noRead} {
		body := o.press(u, o.f[0], http.StatusOK)
		if !strings.Contains(body, `"status":"with_ai"`) || strings.Contains(body, id) || strings.Contains(body, "work_id") || strings.Contains(body, o.starter.id) {
			t.Fatalf("%s: %s", name, body)
		}
	}
	o.runs(o.f[0], 0)
}

func TestAIAskOnce_ManyAtOnce_DB(t *testing.T) {
	o := newAskOnce(t)
	id := o.work(o.f[0], o.f[1])
	list := `{"finding_ids":["` + o.f[0] + `","` + o.f[1] + `","` + o.f[2] + `"]}`
	body := o.expect(o.other, http.MethodPost, "/api/v1/findings/ai-triage/bulk", list, http.StatusAccepted)
	if !strings.Contains(body, `"already_with_ai":2`) || !strings.Contains(body, `"queued":1`) || !strings.Contains(body, `"failed":0`) || strings.Contains(body, id) {
		t.Fatal(body)
	}
	o.runs(o.f[0], 0)
	o.runs(o.f[1], 0)
	o.runs(o.f[2], 1)

	// A second work takes the rest and leaves out what another one has.
	second := o.start(o.other, o.f[0], o.f[1], o.f[2])
	if n := o.count(`SELECT count(*) FROM ai_check_findings WHERE check_id = $1 AND left_out = 'already_with_ai'`, second); n != 2 {
		t.Fatalf("%d left out of the second work, want 2", n)
	}
	if n := o.count(`SELECT count(*) FROM ai_check_findings WHERE check_id = $1 AND left_out IS NULL`, second); n != 1 {
		t.Fatalf("%d in the second work, want 1", n)
	}
}

func TestAIAskOnce_TwoAtOnce_DB(t *testing.T) {
	o := newAskOnce(t)
	var wg sync.WaitGroup
	for i := range 8 {
		who := []policyUser{o.starter, o.other}[i%2]
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := o.q.Ask(context.Background(), shared.MustIDFromString(o.org), shared.MustIDFromString(who.id), []aitriagedom.QueueRequest{
				{Finding: shared.MustIDFromString(o.f[0]), Lane: aitriagedom.LanePress, Connection: "test:" + o.org}}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	o.runs(o.f[0], 1)
}

func TestAIAskOnce_AgainAfterAStopOrAnAnswer_DB(t *testing.T) {
	o := newAskOnce(t)
	id := o.work(o.f[0], o.f[1])
	o.exec(`UPDATE ai_checks SET state = 'stopped' WHERE id = $1`, id)
	o.press(o.other, o.f[0], http.StatusAccepted)
	o.runs(o.f[0], 1)

	o.exec(`UPDATE ai_checks SET state = 'running' WHERE id = $1`, id)
	o.exec(`UPDATE ai_check_findings SET verdict = 'real' WHERE check_id = $1 AND finding_id = $2`, id, o.f[1])
	o.exec(`UPDATE ai_check_questions SET state = 'answered' WHERE check_id = $1 AND key = $2`, id, o.f[1])
	o.press(o.other, o.f[1], http.StatusAccepted)
	o.runs(o.f[1], 1)
}

// A workflow or automatic triage asks nothing about a finding a work has; it
// waits as a mark, for when the work is stopped, and ends with the answer.
func TestAIAskOnce_Automatic_DB(t *testing.T) {
	o := newAskOnce(t)
	ctx, org, finding := context.Background(), shared.MustIDFromString(o.org), shared.MustIDFromString(o.f[0])
	id := o.work(o.f[0])
	run, err := o.q.AskAutomatic(ctx, org, finding, "test:"+o.org, 0, shared.ID{}, "")
	if err != nil || !run.IsZero() {
		t.Fatal(run, err)
	}
	o.runs(o.f[0], 0)
	marked := func() (n int) {
		t.Helper()
		all, err := o.q.Marked(ctx, 1000)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range all {
			if m.Finding == finding {
				n++
			}
		}
		return n
	}
	if n := marked(); n != 0 {
		t.Fatalf("offered %d times while the work has it", n)
	}
	o.exec(`UPDATE ai_checks SET state = 'stopped' WHERE id = $1`, id)
	if n := marked(); n != 1 {
		t.Fatalf("offered %d times after the stop, want 1", n)
	}

	o.exec(`UPDATE ai_checks SET state = 'running' WHERE id = $1`, id)
	var question string
	if err := o.db.QueryRowContext(ctx, `UPDATE ai_check_questions SET state = 'asked' WHERE check_id = $1 RETURNING id::text`, id).Scan(&question); err != nil {
		t.Fatal(err)
	}
	answer := shared.NewID()
	o.exec(`INSERT INTO ai_triage_results (id, tenant_id, finding_id, triage_type, status, completed_at) VALUES ($1, $2, $3, 'manual', 'completed', now())`,
		answer.String(), o.org, o.f[0])
	o.exec(`UPDATE ai_check_questions SET run_id = $2 WHERE id = $1`, question, answer.String())
	if err := o.checks.Settle(ctx, org, shared.MustIDFromString(id), aicheck.Settled{
		Question: aicheck.Question{ID: shared.MustIDFromString(question), Run: answer, Finding: finding, Verdict: "real"},
		Outcome:  aicheck.Answered, Answered: []shared.ID{finding}}); err != nil {
		t.Fatal(err)
	}
	if n := o.count(`SELECT count(*) FROM ai_triage_marks WHERE finding_id = $1`, o.f[0]); n != 0 {
		t.Fatal("the mark outlives the answer")
	}
}

type everyRight struct{}

func (everyRight) Holds(context.Context, shared.ID, shared.ID) (bool, error) { return true, nil }
func (everyRight) MayTriage(context.Context, shared.ID, shared.ID, shared.ID) (bool, error) {
	return true, nil
}

type onePlace string

func (p onePlace) Place(context.Context, shared.ID) (aicheck.Place, error) {
	return aicheck.Place{Connection: string(p), Fingerprint: string(p)}, nil
}

// A prepared work holds nothing. Each finding is judged when it would be asked:
// one answered since, or with another work by then, costs nothing, and the work
// still ends.
func TestAIAskOnce_JudgedWhenAsked_DB(t *testing.T) {
	o := newAskOnce(t)
	ctx, org := context.Background(), shared.MustIDFromString(o.org)
	a := o.work(o.f[0], o.f[1])
	o.exec(`UPDATE ai_checks SET state = 'ready' WHERE id = $1`, a)
	b := o.work(o.f[1])
	o.exec(`UPDATE ai_checks SET state = 'in_line' WHERE id = $1`, b)
	o.exec(`UPDATE ai_check_questions SET in_trial = true WHERE check_id = $1`, b)

	o.press(o.other, o.f[0], http.StatusAccepted)
	o.exec(`UPDATE ai_triage_results SET status = 'completed', completed_at = clock_timestamp() WHERE finding_id = $1`, o.f[0])

	o.exec(`UPDATE ai_checks SET state = 'running', first_seen = true WHERE id = $1`, a)
	engine := aicheckapp.NewEngine(o.checks, everyRight{}, sameAsBefore{}, onePlace("test:"+o.org), logger.NewNop())
	for range 2 {
		if err := engine.Step(ctx, aicheck.Working{Tenant: org, Check: shared.MustIDFromString(a), State: aicheck.StateRunning}); err != nil {
			t.Fatal(err)
		}
	}
	o.runs(o.f[0], 1)
	o.runs(o.f[1], 0)
	for finding, reason := range map[string]string{o.f[0]: "answered_since", o.f[1]: "already_with_ai"} {
		if n := o.count(`SELECT count(*) FROM ai_check_findings WHERE check_id = $1 AND finding_id = $2 AND left_out = '`+reason+`'`, a, finding); n != 1 {
			t.Errorf("not left out as %s", reason)
		}
	}
	if n := o.count(`SELECT count(*) FROM ai_checks WHERE id = $1 AND state = 'done'`, a); n != 1 {
		t.Fatal("the work does not end")
	}
}

// An automation asks while a work has the finding and a person's press is still
// running. The press answers first: the work leaves the finding out, and the
// mark must not have it asked and paid for once more.
func TestAIAskOnce_NoMarkOutlivesAnAnswer_DB(t *testing.T) {
	o := newAskOnce(t)
	ctx, org, finding := context.Background(), shared.MustIDFromString(o.org), shared.MustIDFromString(o.f[0])
	o.press(o.other, o.f[0], http.StatusAccepted)
	id := o.work(o.f[0])
	if _, err := o.q.AskAutomatic(ctx, org, finding, "test:"+o.org, 0, shared.ID{}, ""); err != nil {
		t.Fatal(err)
	}
	o.exec(`UPDATE ai_triage_results SET status = 'completed', completed_at = clock_timestamp() WHERE finding_id = $1`, o.f[0])
	o.exec(`UPDATE ai_checks SET first_seen = true WHERE id = $1`, id)
	engine := aicheckapp.NewEngine(o.checks, everyRight{}, sameAsBefore{}, onePlace("test:"+o.org), logger.NewNop())
	if err := engine.Step(ctx, aicheck.Working{Tenant: org, Check: shared.MustIDFromString(id), State: aicheck.StateRunning}); err != nil {
		t.Fatal(err)
	}
	if n := o.count(`SELECT count(*) FROM ai_check_findings WHERE check_id = $1 AND left_out = 'answered_since'`, id); n != 1 {
		t.Fatal("not left out as answered since")
	}
	if n := o.count(`SELECT count(*) FROM ai_triage_marks WHERE finding_id = $1`, o.f[0]); n != 0 {
		t.Fatal("the mark outlives the answer")
	}
	o.runs(o.f[0], 1)
}

// A press is told when the work that has the finding stands still.
func TestAIAskOnce_PressSaysOnHold_DB(t *testing.T) {
	o := newAskOnce(t)
	id := o.work(o.f[0])
	if body := o.press(o.other, o.f[0], http.StatusOK); strings.Contains(body, "on_hold") {
		t.Fatal(body)
	}
	o.exec(`UPDATE ai_checks SET held = 'person' WHERE id = $1`, id)
	body := o.press(o.other, o.f[0], http.StatusOK)
	if !strings.Contains(body, `"status":"with_ai"`) || !strings.Contains(body, `"on_hold":true`) || strings.Contains(body, id) || strings.Contains(body, "person") {
		t.Fatal(body)
	}
}

// Making a work holds nothing yet, so nobody's press waits for it: up to 20,000
// findings are written without the organization's queue lock.
func TestAIAskOnce_MakingAWorkHoldsNoPress_DB(t *testing.T) {
	o := newAskOnce(t)
	tx, err := o.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	// The lock a press holds while it is put into the queue.
	if _, err := tx.ExecContext(t.Context(), `SELECT pg_advisory_xact_lock(hashtextextended('ai-work-queue:' || $1, 0))`, o.org); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := o.checks.Create(ctx, aicheck.New{
		ID: shared.NewID(), Tenant: shared.MustIDFromString(o.org), Person: shared.MustIDFromString(o.starter.id), LimitTokens: 1000000,
	}, []shared.ID{shared.MustIDFromString(o.f[0])}); err != nil {
		t.Fatalf("making a work waited for the queue: %v", err)
	}
}

// Two works made at the same moment over the same findings: each finding is
// asked once, the other work counts it as already with AI, and both end. A work
// leaves a finding out for good, so neither ever waits for the other.
func TestAIAskOnce_TwoWorksAtOnce_DB(t *testing.T) {
	o := newAskOnce(t)
	ctx, org := context.Background(), shared.MustIDFromString(o.org)
	findings := []shared.ID{shared.MustIDFromString(o.f[0]), shared.MustIDFromString(o.f[1]), shared.MustIDFromString(o.f[2])}
	works := []shared.ID{shared.NewID(), shared.NewID()}
	var wg sync.WaitGroup
	made := make([]error, len(works))
	for i, person := range []policyUser{o.starter, o.other} {
		wg.Go(func() {
			_, made[i] = o.checks.Create(ctx, aicheck.New{ID: works[i], Tenant: org, Person: shared.MustIDFromString(person.id), LimitTokens: 1000000}, findings)
		})
	}
	wg.Wait()
	for i, id := range works {
		if made[i] != nil {
			t.Fatal(made[i])
		}
		for _, f := range o.f {
			q := shared.NewID().String()
			o.exec(`INSERT INTO ai_check_questions (id, check_id, tenant_id, key, place, in_trial) VALUES ($1, $2, $3, $4, 0, true)`, q, id.String(), o.org, f)
			// The input as the finding is described now: an answer to it counts.
			o.exec(`UPDATE ai_check_findings SET question_id = $3, in_trial = true, input = 'one' WHERE check_id = $1 AND finding_id = $2`, id.String(), f, q)
		}
		o.exec(`UPDATE ai_checks SET state = 'in_line', lined_up_at = now() WHERE id = $1`, id.String())
	}

	engine := aicheckapp.NewEngine(o.checks, everyRight{}, sameAsBefore{}, onePlace("test:"+o.org), logger.NewNop())
	done := func() int {
		return o.count(`SELECT count(*) FROM ai_checks WHERE tenant_id = $1 AND state = 'done'`, o.org)
	}
	for round := 0; round < 20 && done() < len(works); round++ {
		for _, id := range works {
			var state string
			if err := o.db.QueryRowContext(ctx, `SELECT state FROM ai_checks WHERE id = $1`, id.String()).Scan(&state); err != nil {
				t.Fatal(err)
			}
			if state == "done" {
				continue
			}
			if err := engine.Step(ctx, aicheck.Working{Tenant: org, Check: id, State: aicheck.State(state)}); err != nil {
				t.Fatal(err)
			}
		}
		// The model answers what was asked; the person lets the rest of a tried work run.
		o.exec(`INSERT INTO ai_triage_verdicts (run_id, tenant_id, verdict, reasons)
			SELECT id, tenant_id, 'real', '[{"text":"r","quote":"q"}]' FROM ai_triage_results WHERE tenant_id = $1 AND status = 'pending'`, o.org)
		o.exec(`UPDATE ai_triage_results SET status = 'completed', completed_at = clock_timestamp() WHERE tenant_id = $1 AND status = 'pending'`, o.org)
		o.exec(`UPDATE ai_checks SET state = 'running', first_seen = true WHERE tenant_id = $1 AND state = 'review'`, o.org)
	}
	if n := done(); n != len(works) {
		t.Fatalf("%d works ended, want %d", n, len(works))
	}
	for _, f := range o.f {
		o.runs(f, 1)
		if n := o.count(`SELECT count(*) FROM ai_check_findings WHERE finding_id = $1 AND left_out = 'already_with_ai'`, f); n != 1 {
			t.Errorf("%d works count it as already with AI, want 1", n)
		}
	}
}
