package postgres

// Security review fixes of the re-judge (docs/architecture/ci-gate-rejudge.md,
// "Threat model"). Requires DATABASE_URL.

import (
	"encoding/json"
	"sync"
	"testing"
	"time"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/durablejob"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func (f *rjFix) revisions(id shared.ID) int {
	f.t.Helper()
	revs, err := f.repo.ListVerdictRevisions(f.ctx, f.tenant, id)
	if err != nil {
		f.t.Fatal(err)
	}
	return len(revs)
}

// No decision, no reopen: a severity, KEV, EPSS or fix change on a blocking
// finding, followed by a check re-run, appends nothing (the snapshot froze
// the finding's facts and a decision must be among the blockers). A judged
// finding that is gone does not open the run either. A decision on one of
// two blockers with the other's severity lowered still fails.
func TestCIRejudge_NoDecisionNoReopen(t *testing.T) {
	f := newRejudgeFix(t)
	fid := f.finding("rj-sev", "critical")
	runID := f.run(runOpts{pr: "70", sha: "7070000000000000000000000000000000000070"}, "rj-sev")
	mustExec(t, f.db, `UPDATE findings SET severity = 'info', is_in_kev = false, epss_score = 0.0001
		WHERE tenant_id = $1 AND id = $2`, f.tenant.String(), fid.String())
	if res := f.rejudge(cirunapp.RejudgeCauseRerequest, runID, nil); res.Reopened != 0 ||
		f.get(runID).Verdict != cirun.VerdictFail || f.revisions(runID) != 1 {
		t.Fatalf("a severity change and a re-run opened the run: %+v", res)
	}
	if res := f.rejudge(cirunapp.RejudgeCauseFinding, fid, nil); res.Reopened != 0 || f.revisions(runID) != 1 {
		t.Fatalf("a finding re-judge without a decision opened the run: %+v", res)
	}

	a := f.finding("rj-two-a", "critical")
	b := f.finding("rj-two-b", "critical")
	both := f.run(runOpts{pr: "71", sha: "7171000000000000000000000000000000000071"}, "rj-two-a", "rj-two-b")
	f.decide(a, "false_positive")
	mustExec(t, f.db, `UPDATE findings SET severity = 'info' WHERE tenant_id = $1 AND id = $2`, f.tenant.String(), b.String())
	if res := f.rejudge(cirunapp.RejudgeCauseFinding, a, nil); res.Reopened != 0 || f.get(both).Verdict != cirun.VerdictFail {
		t.Fatalf("a lowered severity of the other blocker opened the run: %+v", res)
	}

	gone := f.finding("rj-gone", "critical")
	goneRun := f.run(runOpts{pr: "72", sha: "7272000000000000000000000000000000000072"}, "rj-gone")
	other := seedTestAsset(f.ctx, t, f.db, f.tenant)
	mustExec(t, f.db, `UPDATE findings SET asset_id = $3, status = 'false_positive' WHERE tenant_id = $1 AND id = $2`,
		f.tenant.String(), gone.String(), other.String())
	if res := f.rejudge(cirunapp.RejudgeCauseRerequest, goneRun, nil); res.Reopened != 0 || f.get(goneRun).Verdict != cirun.VerdictFail {
		t.Fatalf("a judged finding that left the asset opened the run: %+v", res)
	}
}

// A re-judge no person asked for (a check re-run after decisions) is
// counted by the circuit breaker under the no-person id, never skipped.
func TestCIRejudge_NoPersonIsCounted(t *testing.T) {
	f := newRejudgeFix(t)
	fid := f.finding("rj-np", "critical")
	runID := f.run(runOpts{pr: "73", sha: "7373000000000000000000000000000000000073"}, "rj-np")
	// The decision's own re-judge never ran (the switch was off).
	if err := f.repo.SetReopenOnDecision(f.ctx, f.tenant, false); err != nil {
		t.Fatal(err)
	}
	f.decide(fid, "false_positive")
	f.rejudge(cirunapp.RejudgeCauseFinding, fid, nil)
	if err := f.repo.SetReopenOnDecision(f.ctx, f.tenant, true); err != nil {
		t.Fatal(err)
	}
	if res := f.rejudge(cirunapp.RejudgeCauseRerequest, runID, nil); res.Reopened != 1 {
		t.Fatalf("re-run: %+v", res)
	}
	revs, _ := f.repo.ListVerdictRevisions(f.ctx, f.tenant, runID)
	if len(revs) != 2 || len(revs[1].ActorIDs) != 1 || revs[1].ActorIDs[0] != cirun.NoPersonActorID || !revs[1].Serious {
		t.Fatalf("the re-run's revision is not counted: %+v", revs)
	}
}

// A run being judged on the commit (a new scan not judged yet) keeps the
// commit closed: nothing is appended and the re-judge is queued again for
// later, marked as waiting.
func TestCIRejudge_RunningRunKeepsCommitClosed(t *testing.T) {
	f := newRejudgeFix(t)
	fid := f.finding("rj-busy", "critical")
	const sha = "7474000000000000000000000000000000000074"
	judged := f.run(runOpts{pr: "74", sha: sha}, "rj-busy")
	f.decide(fid, "false_positive")
	scanning := f.run(runOpts{pr: "74", sha: sha, leaveRunning: true})
	actor := shared.NewID()
	res := f.rejudge(cirunapp.RejudgeCauseFinding, fid, &actor)
	if res.Busy != 1 || res.Reopened != 0 || f.get(judged).Verdict != cirun.VerdictFail || f.revisions(judged) != 1 {
		t.Fatalf("re-judged while a scan was in flight: %+v", res)
	}
	var waiting int
	if err := f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM durable_jobs WHERE tenant_id = $1 AND kind = 'ci_rejudge'
		AND status = 'pending' AND payload::jsonb->>'subject' = $2 AND payload::jsonb->>'actor_id' = $3
		AND payload::jsonb ? 'busy_since' AND next_attempt_at > NOW() + INTERVAL '4 minutes'`,
		f.tenant.String(), fid.String(), actor.String()).Scan(&waiting); err != nil || waiting != 1 {
		t.Fatalf("the re-judge was not queued again: %d %v", waiting, err)
	}
	// Once the scan is judged, the next look reopens the commit.
	mustExec(t, f.db, `UPDATE ci_runs SET status = 'evaluated', verdict = 'pass', verdict_detail = '{}', evaluated_at = NOW()
		WHERE tenant_id = $1 AND id = $2`, f.tenant.String(), scanning.String())
	if res := f.rejudge(cirunapp.RejudgeCauseFinding, fid, &actor); res.Reopened != 1 {
		t.Fatalf("after the scan: %+v", res)
	}
}

// A reopen racing an owner's resume never leaves a hold behind: the resume
// takes the person's lock, so the reopen either holds first (and the resume
// releases it) or runs after (and is not held).
func TestCIRejudge_ResumeRaceLeavesNoHold(t *testing.T) {
	f := newRejudgeFix(t)
	person, owner := shared.NewID(), shared.NewID()
	pass := func(locked []cirun.Run) (*cirun.CommitRevisions, error) {
		out := &cirun.CommitRevisions{Serious: true}
		for _, r := range locked {
			out.Revisions = append(out.Revisions, cirun.VerdictRevision{RunID: r.ID, Verdict: cirun.VerdictPass,
				Detail: json.RawMessage(`{}`), Cause: cirun.RevisionCauseDecision, ActorIDs: []shared.ID{person}})
		}
		return out, nil
	}
	for i := range 12 {
		sha := shared.NewID().String()
		key := cirun.CommitKey{RepositoryAssetID: f.asset, PullRequest: "8" + string(rune('a'+i)), CommitSHA: sha}
		f.run(runOpts{pr: key.PullRequest, sha: sha})
		mustExec(t, f.db, `INSERT INTO ci_reopen_pauses (tenant_id, user_id, reopens) VALUES ($1, $2, 20)
			ON CONFLICT (tenant_id, user_id) DO UPDATE SET resumed_at = NULL`, f.tenant.String(), person.String())
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := f.repo.AppendCommitRevisions(f.ctx, f.tenant, key, cirun.CommitRejudge{Build: pass, ActorID: &person, ReopenLimit: 1}); err != nil {
				t.Error(err)
			}
		}()
		go func() {
			defer wg.Done()
			if _, _, err := f.repo.ResumeReopen(f.ctx, f.tenant, person, owner, f.release(f.tenant, person)); err != nil {
				t.Error(err)
			}
		}()
		wg.Wait()
		var left int
		if err := f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM ci_reopen_holds h JOIN ci_reopen_pauses p
			ON p.tenant_id = h.tenant_id AND p.user_id = h.user_id
			WHERE h.tenant_id = $1 AND p.resumed_at IS NOT NULL`, f.tenant.String()).Scan(&left); err != nil || left != 0 {
			t.Fatalf("round %d: %d hold(s) left after the resume: %v", i, left, err)
		}
	}
}

// A hold left after its person was resumed (from before the lock existed,
// or written by hand) blocks nothing, is listed to owners, and resuming
// again releases it.
func TestCIRejudge_OrphanHold(t *testing.T) {
	f := newRejudgeFix(t)
	person := shared.NewID()
	sha := "7575000000000000000000000000000000000075"
	runID := f.run(runOpts{pr: "75", sha: sha})
	mustExec(t, f.db, `INSERT INTO ci_reopen_pauses (tenant_id, user_id, reopens, resumed_at) VALUES ($1, $2, 20, NOW())`,
		f.tenant.String(), person.String())
	mustExec(t, f.db, `INSERT INTO ci_reopen_holds (tenant_id, user_id, repository_asset_id, pull_request, commit_sha, run_id)
		VALUES ($1, $2, $3, '75', $4, $5)`, f.tenant.String(), person.String(), f.asset.String(), sha, runID.String())
	key := cirun.CommitKey{RepositoryAssetID: f.asset, PullRequest: "75", CommitSHA: sha}
	pass := func(locked []cirun.Run) (*cirun.CommitRevisions, error) {
		return &cirun.CommitRevisions{Revisions: []cirun.VerdictRevision{{RunID: locked[0].ID, Verdict: cirun.VerdictPass,
			Detail: json.RawMessage(`{}`), Cause: cirun.RevisionCauseDecision}}}, nil
	}
	pauses, err := f.repo.ReopenPauses(f.ctx, f.tenant)
	if err != nil || len(pauses) != 1 || pauses[0].Paused || pauses[0].Held != 1 {
		t.Fatalf("orphan hold not listed: %+v %v", pauses, err)
	}
	other := shared.NewID()
	if out, err := f.repo.AppendCommitRevisions(f.ctx, f.tenant, key, cirun.CommitRejudge{Build: pass, ActorID: &other}); err != nil || out.Held || !out.Reopened {
		t.Fatalf("an orphan hold blocked the commit: %+v %v", out, err)
	}
	ok, released, err := f.repo.ResumeReopen(f.ctx, f.tenant, person, shared.NewID(), f.release(f.tenant, person))
	if err != nil || !ok || released != 1 {
		t.Fatalf("resume of the orphan: %t %d %v", ok, released, err)
	}
	if p, _ := f.repo.ReopenPauses(f.ctx, f.tenant); len(p) != 0 {
		t.Fatalf("still listed: %+v", p)
	}
}

// Pending re-judges of different causes or people on one subject coexist:
// a check re-run does not replace an owner's release, a second decider
// does not replace the first.
func TestCIRejudge_JobsNotReplaced(t *testing.T) {
	f := newRejudgeFix(t)
	store := NewDurableJobRepository(&DB{DB: f.db})
	run, finding := shared.NewID(), shared.NewID()
	alice, bob := shared.NewID().String(), shared.NewID().String()
	jobs := []durablejob.Job{
		cirunapp.RejudgeJob(f.tenant, cirunapp.RejudgeCauseRelease, run, alice, true),
		cirunapp.RejudgeJob(f.tenant, cirunapp.RejudgeCauseRerequest, run, "", false),
		cirunapp.RejudgeJob(f.tenant, cirunapp.RejudgeCauseFinding, finding, alice, false),
		cirunapp.RejudgeJob(f.tenant, cirunapp.RejudgeCauseFinding, finding, bob, false),
	}
	for _, j := range jobs {
		if err := store.Enqueue(f.ctx, 20*time.Second, j); err != nil {
			t.Fatal(err)
		}
	}
	var n, released int
	if err := f.db.QueryRowContext(f.ctx, `SELECT count(*), count(*) FILTER (WHERE (payload::jsonb->>'released')::boolean)
		FROM durable_jobs WHERE tenant_id = $1 AND kind = 'ci_rejudge' AND status = 'pending'
		AND payload::jsonb->>'subject' IN ($2, $3)`, f.tenant.String(), run.String(), finding.String()).Scan(&n, &released); err != nil ||
		n != 4 || released != 1 {
		t.Fatalf("pending jobs %d (released %d), want 4 (1): %v", n, released, err)
	}
}

// A revision is deleted only with its run.
func TestCIRunVerdicts_DeletedOnlyWithTheRun(t *testing.T) {
	f := newRejudgeFix(t)
	runID := f.run(runOpts{pr: "76", sha: "7676000000000000000000000000000000000076"})
	if _, err := f.db.ExecContext(f.ctx, `DELETE FROM ci_run_verdicts WHERE tenant_id = $1 AND run_id = $2`,
		f.tenant.String(), runID.String()); err == nil {
		t.Fatal("a revision was deleted on its own")
	}
	if f.revisions(runID) != 1 {
		t.Fatal("the revision is gone")
	}
	mustExec(t, f.db, `DELETE FROM ci_runs WHERE tenant_id = $1 AND id = $2`, f.tenant.String(), runID.String())
	var n int
	if err := f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM ci_run_verdicts WHERE run_id = $1`, runID.String()).Scan(&n); err != nil || n != 0 {
		t.Fatalf("the run's revisions stayed: %d %v", n, err)
	}
}
