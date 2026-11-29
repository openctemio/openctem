package postgres

// Re-judging blocked CI runs after a decision, on a real database
// (docs/architecture/ci-gate-rejudge.md): the service with this repository,
// a fake code host. Requires DATABASE_URL.

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/durablejob"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// fakeHeads answers the head check: every run is current unless listed.
type fakeHeads struct {
	mu    sync.Mutex
	stale map[shared.ID]bool
	calls int
}

func (h *fakeHeads) HeadIsCurrent(_ context.Context, run *cirun.Run) (bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls++
	return !h.stale[run.ID], nil
}

type rjFix struct {
	t      *testing.T
	ctx    context.Context
	db     *sql.DB
	repo   *CIRunRepository
	tenant shared.ID
	asset  shared.ID
	heads  *fakeHeads
	svc    *cirunapp.Service
}

func newRejudgeFix(t *testing.T) *rjFix {
	t.Helper()
	db := openSensorDB(t)
	ctx := context.Background()
	f := &rjFix{t: t, ctx: ctx, db: db, repo: NewCIRunRepository(&DB{DB: db}), heads: &fakeHeads{stale: map[shared.ID]bool{}}}
	f.tenant = seedTestTenant(ctx, t, db)
	f.asset = seedTestAsset(ctx, t, db, f.tenant)
	f.svc = f.service(f.repo)
	return f
}

// release builds the release jobs a resume queues (the settings service's).
func (f *rjFix) release(tenant, person shared.ID) func(shared.ID) durablejob.Job {
	return func(run shared.ID) durablejob.Job {
		return cirunapp.RejudgeJob(tenant, cirunapp.RejudgeCauseRelease, run, person.String(), true)
	}
}

func (f *rjFix) service(repo cirun.Repository) *cirunapp.Service {
	svc := cirunapp.NewService(cirunapp.Deps{Repo: repo}, cirunapp.Config{WebBaseURL: "https://console.example"}, logger.NewNop())
	svc.SetHeadChecker(f.heads)
	svc.SetRejudgeQueue(cirunapp.NewRejudgeQueue(NewDurableJobRepository(&DB{DB: f.db}), nil))
	return svc
}

func (f *rjFix) finding(fp, severity string) shared.ID {
	f.t.Helper()
	return f.findingOn(f.tenant, f.asset, fp, severity)
}

func (f *rjFix) findingOn(tenant, asset shared.ID, fp, severity string) shared.ID {
	f.t.Helper()
	id := shared.NewID()
	mustExec(f.t, f.db, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
		VALUES ($1, $2, $3, 'sast', 'rj-tool', 'rj finding', $4, $5, 'new')`, id.String(), tenant.String(), asset.String(), severity, fp)
	return id
}

func (f *rjFix) decide(id shared.ID, status string) {
	f.t.Helper()
	mustExec(f.t, f.db, `UPDATE findings SET status = $3 WHERE tenant_id = $1 AND id = $2`, f.tenant.String(), id.String(), status)
}

type runOpts struct {
	tenant, asset shared.ID
	pr, sha       string
	scanFailures  int
	defaultBranch bool
	leaveRunning  bool
}

// run creates a run that recorded the fingerprints and stores its verdict
// with a snapshot, the way the gate does (every finding judged, the
// default policy otherwise).
func (f *rjFix) run(o runOpts, fps ...string) shared.ID {
	f.t.Helper()
	if o.tenant.IsZero() {
		o.tenant, o.asset = f.tenant, f.asset
	}
	now := time.Now().UTC()
	_, hash, _ := cirun.NewToken()
	exp := now.Add(time.Hour)
	r := &cirun.Run{ID: shared.NewID(), TenantID: o.tenant, RepositoryAssetID: o.asset, Provider: cirun.ProviderGitHub,
		Issuer: "https://issuer.example", Repository: "github.com/acme/api", Status: cirun.StatusRunning, TokenHash: hash,
		TokenExpiresAt: &exp, CreatedAt: now, UpdatedAt: now, PullRequest: o.pr, CommitSHA: o.sha, CommitVerified: true,
		IsDefaultBranch: o.defaultBranch}
	if err := f.repo.CreateRun(f.ctx, r); err != nil {
		f.t.Fatal(err)
	}
	if len(fps) > 0 {
		if err := f.repo.ReserveRunReport(f.ctx, o.tenant, r.ID); err != nil {
			f.t.Fatal(err)
		}
		if err := f.repo.RecordRunReport(f.ctx, o.tenant, r.ID, fps); err != nil {
			f.t.Fatal(err)
		}
	}
	if o.leaveRunning {
		return r.ID
	}
	stored, err := f.repo.GetRun(f.ctx, o.tenant, r.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	findings, err := f.repo.RunFindings(f.ctx, o.tenant, r.ID, o.asset)
	if err != nil {
		f.t.Fatal(err)
	}
	pol := cirun.DefaultGatePolicy()
	pol.NewFindingsOnly = false
	in := cirun.GateInput{Policy: pol, PolicySource: cirun.ScopeDefault, Findings: findings, ScanFailures: o.scanFailures,
		NoResults: stored.ReportsCount == 0, DefaultBranch: o.defaultBranch, Now: now}
	gv := cirun.Evaluate(in)
	detail, _ := json.Marshal(cirunapp.Verdict{RunID: r.ID.String(), GateVerdict: gv})
	snap, _ := json.Marshal(cirun.NewJudgeSnapshot(in, ""))
	if err := f.repo.SaveVerdictRecord(f.ctx, cirun.VerdictRecord{TenantID: o.tenant, RunID: r.ID, Verdict: gv.Verdict,
		Detail: detail, At: now, ExpectFindings: stored.FindingsCount, Snapshot: snap}); err != nil {
		f.t.Fatal(err)
	}
	return r.ID
}

func (f *rjFix) get(id shared.ID) *cirun.Run {
	f.t.Helper()
	r, err := f.repo.GetRun(f.ctx, f.tenant, id)
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

func (f *rjFix) rejudge(cause string, subject shared.ID, actor *shared.ID) cirunapp.RejudgeResult {
	f.t.Helper()
	res, err := f.svc.Rejudge(f.ctx, cirunapp.RejudgeRequest{TenantID: f.tenant, Cause: cause, SubjectID: subject, ActorID: actor})
	if err != nil {
		f.t.Fatal(err)
	}
	return res
}

// A pending request (the finding's status unchanged) reopens nothing; the
// final decision does: a decision revision is appended, the first verdict
// stays, revisions never change, the decoration is queued, and a gate job
// asking again gets the latest revision.
func TestCIRejudge_PendingThenFinalDecision(t *testing.T) {
	f := newRejudgeFix(t)
	fid := f.finding("rj-crit", "critical")
	runID := f.run(runOpts{pr: "7", sha: "aaaa000000000000000000000000000000000001"}, "rj-crit")
	if f.get(runID).Verdict != cirun.VerdictFail {
		t.Fatal("the run does not fail first")
	}
	mustExec(t, f.db, `UPDATE ci_runs SET decoration_state = 'posted' WHERE id = $1`, runID.String())

	if res := f.rejudge(cirunapp.RejudgeCauseFinding, fid, nil); res.Reopened != 0 || res.Unchanged != 1 {
		t.Fatalf("pending: %+v", res)
	}
	if f.heads.calls != 0 {
		t.Fatal("a re-judge that opens nothing asked the code host")
	}

	f.decide(fid, "false_positive")
	actor := shared.NewID()
	if res := f.rejudge(cirunapp.RejudgeCauseFinding, fid, &actor); res.Reopened != 1 {
		t.Fatalf("final decision: %+v", res)
	}
	run := f.get(runID)
	if run.Verdict != cirun.VerdictPass || run.VerdictRevision != 2 || run.VerdictRevisedAt == nil ||
		run.DecorationState != cirun.DecorationPending {
		t.Fatalf("revised run: verdict %s revision %d decoration %q", run.Verdict, run.VerdictRevision, run.DecorationState)
	}
	revs, err := f.repo.ListVerdictRevisions(f.ctx, f.tenant, runID)
	if err != nil || len(revs) != 2 || revs[0].Verdict != cirun.VerdictFail || revs[0].Cause != cirun.RevisionCauseEvaluate ||
		revs[1].Verdict != cirun.VerdictPass || revs[1].Cause != cirun.RevisionCauseDecision || !revs[1].Reopened ||
		len(revs[1].ActorIDs) != 1 || revs[1].ActorIDs[0] != actor {
		t.Fatalf("revisions: %+v %v", revs, err)
	}
	if !revs[1].Serious {
		t.Fatal("a reopen that unblocked a critical finding is not serious")
	}
	if _, err := f.db.ExecContext(f.ctx, `UPDATE ci_run_verdicts SET verdict = 'fail' WHERE run_id = $1`, runID.String()); err == nil {
		t.Fatal("a verdict revision was rewritten")
	}

	// A retried gate job asks again: it gets the latest revision.
	v, err := f.svc.Evaluate(f.ctx, run, cirunapp.EvaluateInput{ScanFailures: 3})
	if err != nil || v.Verdict != cirun.VerdictPass || v.Revision == nil || v.Revision.Number != 2 ||
		v.Revision.Decided[cirun.DecisionFalsePositive] != 1 {
		t.Fatalf("evaluate after the re-judge: %+v %v", v, err)
	}
	// The revision view names no person.
	if strings.Contains(string(run.VerdictDetail), actor.String()) {
		t.Fatal("the stored verdict names the decider")
	}

	// Asking again changes nothing.
	if res := f.rejudge(cirunapp.RejudgeCauseFinding, fid, &actor); res.Reopened != 0 || res.Commits != 0 {
		t.Fatalf("second re-judge: %+v", res)
	}
}

// The commit is the unit: with two pipelines on the pull request head, a
// decision that opens one run revises it but the commit stays blocked by
// the other; the decision that opens the last failing run reopens the
// commit.
func TestCIRejudge_CommitOfSeveralPipelines(t *testing.T) {
	f := newRejudgeFix(t)
	const sha = "bbbb000000000000000000000000000000000002"
	// Two runs without a pipeline are two pipelines of the commit.
	one := f.finding("rj-one", "high")
	two := f.finding("rj-two", "high")
	runA := f.run(runOpts{pr: "8", sha: sha}, "rj-one")
	runB := f.run(runOpts{pr: "8", sha: sha}, "rj-two")

	f.decide(one, "false_positive")
	res := f.rejudge(cirunapp.RejudgeCauseFinding, one, nil)
	if res.Reopened != 0 || f.get(runA).Verdict != cirun.VerdictPass || f.get(runB).Verdict != cirun.VerdictFail {
		t.Fatalf("first decision: %+v A %s B %s", res, f.get(runA).Verdict, f.get(runB).Verdict)
	}
	revs, _ := f.repo.ListVerdictRevisions(f.ctx, f.tenant, runA)
	if len(revs) != 2 || revs[1].Reopened {
		t.Fatalf("a run revised while the commit stays blocked counted as a reopen: %+v", revs)
	}

	f.decide(two, "false_positive")
	if res := f.rejudge(cirunapp.RejudgeCauseFinding, two, nil); res.Reopened != 1 || f.get(runB).Verdict != cirun.VerdictPass {
		t.Fatalf("second decision: %+v", res)
	}
}

// A new push never inherits a pass: the pull request's head is the commit
// of its latest run, and the code host must still report it as the open
// head. The run's own failures are never cleared.
func TestCIRejudge_NoInheritanceAndInfrastructureReasons(t *testing.T) {
	f := newRejudgeFix(t)
	fid := f.finding("rj-push", "critical")
	old := f.run(runOpts{pr: "9", sha: "cccc000000000000000000000000000000000003"}, "rj-push")
	f.run(runOpts{pr: "9", sha: "cccc000000000000000000000000000000000004", leaveRunning: true}, "rj-push")
	stale := f.run(runOpts{pr: "10", sha: "cccc000000000000000000000000000000000005"}, "rj-push")
	f.heads.stale[stale] = true
	failed := f.run(runOpts{pr: "11", sha: "cccc000000000000000000000000000000000006", scanFailures: 1}, "rj-push")
	open := f.run(runOpts{pr: "12", sha: "cccc000000000000000000000000000000000007"}, "rj-push")

	f.decide(fid, "false_positive")
	res := f.rejudge(cirunapp.RejudgeCauseFinding, fid, nil)
	// Pull request 9's head is the new commit (still running): its older
	// commit is no candidate. 10 is stale on the code host, 11 keeps its
	// scan failure, 12 reopens.
	if res.Commits != 3 || res.Stale != 1 || res.Unchanged != 1 || res.Reopened != 1 {
		t.Fatalf("re-judge: %+v", res)
	}
	for name, id := range map[string]shared.ID{"older commit": old, "stale head": stale, "scan failure": failed} {
		if f.get(id).Verdict != cirun.VerdictFail {
			t.Errorf("%s: the run was opened", name)
		}
	}
	if f.get(open).Verdict != cirun.VerdictPass {
		t.Fatal("the current head was not reopened")
	}

	// The switch off: nothing is re-judged.
	sw := f.finding("rj-switch", "critical")
	blocked := f.run(runOpts{pr: "14", sha: "cccc000000000000000000000000000000000008"}, "rj-switch")
	if err := f.repo.SetReopenOnDecision(f.ctx, f.tenant, false); err != nil {
		t.Fatal(err)
	}
	f.decide(sw, "false_positive")
	if res := f.rejudge(cirunapp.RejudgeCauseFinding, sw, nil); res.Commits != 0 || f.get(blocked).Verdict != cirun.VerdictFail {
		t.Fatalf("re-judged with the switch off: %+v", res)
	}
}

// Another tenant's decision, job or request never touches this tenant's
// runs: the tenant is the job row's, every query is scoped by it.
func TestCIRejudge_CrossTenantRefused(t *testing.T) {
	f := newRejudgeFix(t)
	fid := f.finding("rj-x", "critical")
	runID := f.run(runOpts{pr: "13", sha: "dddd000000000000000000000000000000000008"}, "rj-x")
	f.decide(fid, "false_positive")

	other := seedTestTenant(f.ctx, t, f.db)
	res, err := f.svc.Rejudge(f.ctx, cirunapp.RejudgeRequest{TenantID: other, Cause: cirunapp.RejudgeCauseFinding, SubjectID: fid})
	if err != nil || res.Commits != 0 {
		t.Fatalf("another tenant's re-judge: %+v %v", res, err)
	}
	res, err = f.svc.Rejudge(f.ctx, cirunapp.RejudgeRequest{TenantID: other, Cause: cirunapp.RejudgeCauseRerequest, SubjectID: runID})
	if err != nil || res.Commits != 0 {
		t.Fatalf("another tenant's check re-run: %+v %v", res, err)
	}
	key := cirun.CommitKey{RepositoryAssetID: f.asset, PullRequest: "13", CommitSHA: "dddd000000000000000000000000000000000008"}
	built := false
	out, err := f.repo.AppendCommitRevisions(f.ctx, other, key, cirun.CommitRejudge{Build: func([]cirun.Run) (*cirun.CommitRevisions, error) {
		built = true
		return nil, nil
	}})
	if err != nil || built || len(out.Revisions) != 0 {
		t.Fatalf("another tenant locked this tenant's runs: %+v built=%t %v", out, built, err)
	}
	if runs, _ := f.repo.CommitRuns(f.ctx, other, key); len(runs) != 0 {
		t.Fatal("another tenant read this tenant's runs")
	}
	if f.get(runID).Verdict != cirun.VerdictFail {
		t.Fatal("a cross-tenant request changed the verdict")
	}

	// The job row's tenant wins over anything a payload says.
	req, err := cirunapp.ParseRejudgeJob(durablejob.Claimed{Job: durablejob.Job{Kind: durablejob.KindCIRejudge, TenantID: other,
		SubjectID: fid, Payload: `{"cause":"finding","tenant_id":"` + f.tenant.String() + `"}`}})
	if err != nil || req.TenantID != other {
		t.Fatalf("payload tenant: %+v %v", req, err)
	}
	// A released flag only comes with a release naming its person.
	if _, err := cirunapp.ParseRejudgeJob(durablejob.Claimed{Job: durablejob.Job{Kind: durablejob.KindCIRejudge, TenantID: f.tenant,
		SubjectID: fid, Payload: `{"cause":"finding","released":true}`}}); err == nil {
		t.Fatal("a non-release job carried a release")
	}

	// Our own tenant re-judges it.
	if res := f.rejudge(cirunapp.RejudgeCauseFinding, fid, nil); res.Reopened != 1 {
		t.Fatalf("own tenant: %+v", res)
	}
}

// The circuit breaker counts serious reopens per person and pull request;
// past the limit the person is paused and their reopens are held, not
// dropped. A held commit is not reopened by anyone else's re-judge. An
// owner's resume releases the holds as re-judge jobs in one transaction,
// and the released re-judge reopens.
func TestCIRejudge_CircuitBreakerHolds(t *testing.T) {
	f := newRejudgeFix(t)
	person := shared.NewID()
	type pr struct {
		key cirun.CommitKey
		run shared.ID
	}
	prs := make([]pr, 3)
	for i := range prs {
		sha := "eeee00000000000000000000000000000000000" + string(rune('1'+i))
		n := string(rune('a' + i))
		prs[i] = pr{key: cirun.CommitKey{RepositoryAssetID: f.asset, PullRequest: "2" + n, CommitSHA: sha},
			run: f.run(runOpts{pr: "2" + n, sha: sha})}
	}
	pass := func(locked []cirun.Run) (*cirun.CommitRevisions, error) {
		out := &cirun.CommitRevisions{Serious: true}
		for _, r := range locked {
			out.Revisions = append(out.Revisions, cirun.VerdictRevision{RunID: r.ID, Verdict: cirun.VerdictPass,
				Detail: json.RawMessage(`{}`), Cause: cirun.RevisionCauseDecision, ActorIDs: []shared.ID{person}})
		}
		return out, nil
	}
	reopen := func(p pr, actor *shared.ID, released bool) cirun.CommitOutcome {
		t.Helper()
		out, err := f.repo.AppendCommitRevisions(f.ctx, f.tenant, p.key, cirun.CommitRejudge{Build: pass, ActorID: actor,
			ReopenLimit: 1, Released: released})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	if out := reopen(prs[0], &person, false); !out.Reopened || !out.Serious || out.Held {
		t.Fatalf("first reopen: %+v", out)
	}
	if out := reopen(prs[1], &person, false); !out.Held || !out.PausedNow || len(out.Revisions) != 0 {
		t.Fatalf("over the limit: %+v", out)
	}
	if out := reopen(prs[2], &person, false); !out.Held || out.PausedNow {
		t.Fatalf("while paused: %+v", out)
	}
	if f.get(prs[1].run).Verdict != cirun.VerdictFail || f.get(prs[2].run).Verdict != cirun.VerdictFail {
		t.Fatal("a held reopen changed a verdict")
	}
	// Nobody else opens a held commit (a re-run of the check, another
	// decider).
	if out := reopen(prs[1], nil, false); !out.Held {
		t.Fatalf("a held commit was reopened without an owner: %+v", out)
	}

	pauses, err := f.repo.ReopenPauses(f.ctx, f.tenant)
	if err != nil || len(pauses) != 1 || pauses[0].UserID != person || pauses[0].Held != 2 {
		t.Fatalf("pauses: %+v %v", pauses, err)
	}
	other := seedTestTenant(f.ctx, t, f.db)
	if ok, _, err := f.repo.ResumeReopen(f.ctx, other, person, shared.NewID(), f.release(other, person)); err != nil || ok {
		t.Fatalf("another tenant resumed the person: %t %v", ok, err)
	}
	owner := shared.NewID()
	ok, released, err := f.repo.ResumeReopen(f.ctx, f.tenant, person, owner, f.release(f.tenant, person))
	if err != nil || !ok || released != 2 {
		t.Fatalf("resume: %t %d %v", ok, released, err)
	}
	var jobs int
	if err := f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM durable_jobs WHERE tenant_id = $1 AND kind = 'ci_rejudge'
		AND payload::jsonb->>'cause' = 'release' AND (payload::jsonb->>'released')::boolean
		AND payload::jsonb->>'subject' = ANY($2::text[])`, f.tenant.String(),
		"{"+prs[1].run.String()+","+prs[2].run.String()+"}").Scan(&jobs); err != nil || jobs != 2 {
		t.Fatalf("release jobs: %d %v", jobs, err)
	}
	if p, _ := f.repo.ReopenPauses(f.ctx, f.tenant); len(p) != 0 {
		t.Fatalf("still paused: %+v", p)
	}
	if out := reopen(prs[1], &person, true); !out.Reopened {
		t.Fatalf("released reopen: %+v", out)
	}
	if ok, _, _ := f.repo.ResumeReopen(f.ctx, f.tenant, person, owner, f.release(f.tenant, person)); ok {
		t.Fatal("resumed a person who was not paused")
	}
}

// Two decisions racing on one commit are judged one after the other: one
// decision revision, monotonic revision numbers.
func TestCIRejudge_ConcurrentDecisions(t *testing.T) {
	f := newRejudgeFix(t)
	a := f.finding("rj-race-a", "high")
	b := f.finding("rj-race-b", "high")
	runID := f.run(runOpts{pr: "30", sha: "ffff000000000000000000000000000000000009"}, "rj-race-a", "rj-race-b")
	f.decide(a, "false_positive")
	f.decide(b, "false_positive")
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, id := range []shared.ID{a, b} {
		wg.Add(1)
		go func(i int, id shared.ID) {
			defer wg.Done()
			_, errs[i] = f.svc.Rejudge(f.ctx, cirunapp.RejudgeRequest{TenantID: f.tenant, Cause: cirunapp.RejudgeCauseFinding, SubjectID: id})
		}(i, id)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	revs, err := f.repo.ListVerdictRevisions(f.ctx, f.tenant, runID)
	if err != nil || len(revs) != 2 || revs[0].Revision != 1 || revs[1].Revision != 2 || f.get(runID).VerdictRevision != 2 {
		t.Fatalf("revisions after racing decisions: %+v %v", revs, err)
	}
}

// A false positive decided on a finding first seen in a pull request still
// counts after the merge: the decision is on the finding (its fingerprint),
// not on the run, so a default-branch run that sees it again honors it.
func TestCIRejudge_DecisionSurvivesMerge(t *testing.T) {
	f := newRejudgeFix(t)
	fid := f.finding("rj-merge", "critical")
	f.run(runOpts{pr: "40", sha: "1111000000000000000000000000000000000010"}, "rj-merge")
	f.decide(fid, "false_positive")
	main := f.run(runOpts{sha: "1111000000000000000000000000000000000011", defaultBranch: true}, "rj-merge")
	if v := f.get(main).Verdict; v != cirun.VerdictPass {
		t.Fatalf("the default-branch run after the merge: %s", v)
	}
}

// A retried gate-only job joins the judged run and gets its verdict; a
// later attempt's first upload opens the run for a fresh verdict, a token
// of the judged attempt does not.
func TestCIReopenForAttempt(t *testing.T) {
	f := newRejudgeFix(t)
	runID := f.run(runOpts{pr: "50", sha: "2222000000000000000000000000000000000012"})
	mustExec(t, f.db, `UPDATE ci_runs SET aggregate = true, evidence_union = true, scan_failures = 1 WHERE id = $1`, runID.String())
	_, oldHash, _ := cirun.NewToken()
	mustExec(t, f.db, `INSERT INTO ci_run_tokens (token_hash, tenant_id, run_id, expires_at, created_at)
		VALUES ($1, $2, $3, NOW() + INTERVAL '1 hour', NOW() - INTERVAL '1 hour')`, oldHash, f.tenant.String(), runID.String())
	if ok, err := f.repo.ReopenForAttempt(f.ctx, f.tenant, runID, oldHash); err != nil || ok {
		t.Fatalf("a token of the judged attempt opened the run: %t %v", ok, err)
	}
	_, newHash, _ := cirun.NewToken()
	if err := f.repo.AddRunToken(f.ctx, f.tenant, runID, newHash, "job-2", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("a later attempt could not join the judged run: %v", err)
	}
	run, err := f.repo.GetRunByTokenHash(f.ctx, newHash, time.Now())
	if err != nil || run.Status != cirun.StatusEvaluated || string(run.AuthTokenHash) != string(newHash) {
		t.Fatalf("joined run: %+v %v", run, err)
	}
	other := seedTestTenant(f.ctx, t, f.db)
	if ok, _ := f.repo.ReopenForAttempt(f.ctx, other, runID, newHash); ok {
		t.Fatal("another tenant opened the run")
	}
	if ok, err := f.repo.ReopenForAttempt(f.ctx, f.tenant, runID, newHash); err != nil || !ok {
		t.Fatalf("a later attempt's upload did not open the run: %t %v", ok, err)
	}
	if r := f.get(runID); r.Status != cirun.StatusRunning || r.CarriedScanFailures != 1 {
		t.Fatalf("opened run: status %s carried %d", r.Status, r.CarriedScanFailures)
	}
}

// The GitLab gate job is retried at most once per revision.
func TestCIMarkGateJobRetried(t *testing.T) {
	f := newRejudgeFix(t)
	runID := f.run(runOpts{pr: "60", sha: "3333000000000000000000000000000000000013"})
	for i, c := range []struct {
		rev  int
		want bool
	}{{2, true}, {2, false}, {1, false}, {3, true}} {
		got, err := f.repo.MarkGateJobRetried(f.ctx, f.tenant, runID, c.rev)
		if err != nil || got != c.want {
			t.Fatalf("step %d (revision %d): %t %v, want %t", i, c.rev, got, err, c.want)
		}
	}
	other := seedTestTenant(f.ctx, t, f.db)
	if got, _ := f.repo.MarkGateJobRetried(f.ctx, other, runID, 9); got {
		t.Fatal("another tenant marked the run")
	}
}

// A delayed durable job is not due before its delay, and a burst for one
// subject stays one pending job.
func TestDurableJobEnqueueDelay(t *testing.T) {
	f := newRejudgeFix(t)
	store := NewDurableJobRepository(&DB{DB: f.db})
	subject := shared.NewID()
	job := durablejob.Job{Kind: durablejob.KindCIRejudge, TenantID: f.tenant, SubjectID: subject, Payload: `{"cause":"finding"}`}
	for range 3 {
		if err := store.Enqueue(f.ctx, 20*time.Second, job); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	var due time.Time
	if err := f.db.QueryRowContext(f.ctx, `SELECT count(*), max(next_attempt_at) FROM durable_jobs WHERE subject_id = $1`,
		subject.String()).Scan(&n, &due); err != nil || n != 1 {
		t.Fatalf("pending jobs: %d %v", n, err)
	}
	if time.Until(due) < 10*time.Second {
		t.Fatalf("due in %s, want about 20s", time.Until(due))
	}
	claimed, err := store.Claim(f.ctx, []durablejob.Kind{durablejob.KindCIRejudge}, 50, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range claimed {
		if c.SubjectID == subject {
			t.Fatal("a delayed job was claimed before its delay")
		}
	}
}
