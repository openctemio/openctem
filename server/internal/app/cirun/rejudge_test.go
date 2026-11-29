package cirun

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/scm/githubapp"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/durablejob"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The head check a re-judge relies on: only an open pull or merge request
// whose head is the run's verified commit is current. Anything it cannot
// tell is false; a code-host error is returned (the re-judge is retried).
func TestHeadIsCurrent(t *testing.T) {
	tenant := shared.NewID()
	ctx := context.Background()
	gh := func(mod func(*cirun.Run), pr githubapp.PullRequest, prErr error) (bool, error) {
		run := cirun.Run{ID: shared.NewID(), TenantID: tenant, Provider: cirun.ProviderGitHub, Repository: "github.com/acme/api",
			PullRequest: "7", CommitSHA: "merge1", CommitVerified: true}
		if mod != nil {
			mod(&run)
		}
		p := &fakePoster{pr: pr, prErr: prErr}
		job := NewDecorationJob(fakeDecorationRepo{}, fakeInstalls{tenant: tenant}, p, "https://c", nil)
		return job.HeadIsCurrent(ctx, &run)
	}
	open := githubapp.PullRequest{State: "open", MergeCommitSHA: "merge1"}
	open.Head.SHA = "head1"
	if ok, err := gh(nil, open, nil); !ok || err != nil {
		t.Fatalf("open pull request on the judged commit: %t %v", ok, err)
	}
	moved := open
	moved.MergeCommitSHA, moved.Head.SHA = "merge2", "head2"
	closed := open
	closed.State = "closed"
	merged := open
	merged.Merged = true
	for name, c := range map[string]struct {
		mod func(*cirun.Run)
		pr  githubapp.PullRequest
	}{
		"head moved":      {nil, moved},
		"closed":          {nil, closed},
		"merged":          {nil, merged},
		"fork":            {func(r *cirun.Run) { r.Fork = true }, open},
		"unverified":      {func(r *cirun.Run) { r.CommitVerified = false }, open},
		"no pull request": {func(r *cirun.Run) { r.PullRequest = "" }, open},
		"other account":   {func(r *cirun.Run) { r.Repository = "github.com/evil/api" }, open},
		"other tenant":    {func(r *cirun.Run) { r.TenantID = shared.NewID() }, open},
	} {
		if ok, err := gh(c.mod, c.pr, nil); ok || err != nil {
			t.Errorf("%s: current=%t err=%v, want false", name, ok, err)
		}
	}
	if _, err := gh(nil, open, errors.New("github down")); err == nil {
		t.Fatal("a code-host error was swallowed")
	}

	glRun := cirun.Run{ID: shared.NewID(), TenantID: tenant, Provider: cirun.ProviderGitLab, Repository: "gitlab.example.com/acme/api",
		PullRequest: "3", CommitSHA: "abc", CommitVerified: true}
	for state, want := range map[string]bool{"opened": true, "merged": false, "closed": false} {
		job := NewDecorationJob(fakeDecorationRepo{}, fakeInstalls{}, nil, "https://c", nil)
		job.SetGitLab(fakeGitLabClients{tenant: tenant, api: &fakeGitLabAPI{mrSHA: "abc", mrState: state}})
		if ok, err := job.HeadIsCurrent(ctx, &glRun); ok != want || err != nil {
			t.Errorf("gitlab %s: %t %v", state, ok, err)
		}
	}
	job := NewDecorationJob(fakeDecorationRepo{}, fakeInstalls{}, nil, "https://c", nil)
	job.SetGitLab(fakeGitLabClients{tenant: tenant, api: &fakeGitLabAPI{mrSHA: "def", mrState: "opened"}})
	if ok, _ := job.HeadIsCurrent(ctx, &glRun); ok {
		t.Fatal("gitlab: a merge request with newer commits is current")
	}
}

type rerequestRepo struct {
	cirun.Repository
	runs     map[string]*cirun.Run // pull request -> latest run
	asked    []string
	reopened bool
	opened   []byte
}

func (r *rerequestRepo) LatestPullRequestRun(_ context.Context, tenantID shared.ID, repository, pr string) (*cirun.Run, error) {
	r.asked = append(r.asked, tenantID.String()+"|"+repository+"|"+pr)
	if run, ok := r.runs[pr]; ok {
		return run, nil
	}
	return nil, cirun.ErrRunNotFound
}

func (r *rerequestRepo) ReopenForAttempt(_ context.Context, _, _ shared.ID, hash []byte) (bool, error) {
	r.opened = hash
	return r.reopened, nil
}

type memEnqueuer struct {
	jobs  []durablejob.Job
	delay time.Duration
}

func (m *memEnqueuer) Enqueue(_ context.Context, delay time.Duration, jobs ...durablejob.Job) error {
	m.delay = delay
	m.jobs = append(m.jobs, jobs...)
	return nil
}

// A re-run of the check queues one coalesced re-judge per named pull request
// that has a run, in the installation's tenant, bounded; the job carries no
// person, so the circuit breaker cannot be spent or bypassed through it.
func TestCheckRerequestedQueuesRejudge(t *testing.T) {
	tenant := shared.NewID()
	run := &cirun.Run{ID: shared.NewID(), TenantID: tenant}
	repo := &rerequestRepo{runs: map[string]*cirun.Run{"5": run}}
	store := &memEnqueuer{}
	s := NewService(Deps{Repo: repo}, Config{}, logger.NewNop())
	s.SetRejudgeQueue(NewRejudgeQueue(store, nil))
	if err := s.CheckRerequested(context.Background(), tenant, "github.com/Acme/API", []int{5, 6, -1, 7, 8, 9, 10, 11}); err != nil {
		t.Fatal(err)
	}
	if len(repo.asked) != maxRerequestPullRequests-1 || repo.asked[0] != tenant.String()+"|github.com/acme/api|5" {
		t.Fatalf("looked up %v", repo.asked)
	}
	if len(store.jobs) != 1 || store.delay != rejudgeCoalesce {
		t.Fatalf("jobs %+v delay %s", store.jobs, store.delay)
	}
	req, err := ParseRejudgeJob(durablejob.Claimed{Job: store.jobs[0]})
	if err != nil || req.Cause != RejudgeCauseRerequest || req.SubjectID != run.ID || req.TenantID != tenant || req.ActorID != nil {
		t.Fatalf("job = %+v %v", req, err)
	}
}

// Only a later attempt's upload to an evaluated aggregate run asks to open
// it, with the token it authenticated with.
func TestReopenForAttemptOnUpload(t *testing.T) {
	repo := &rerequestRepo{reopened: true}
	s := NewService(Deps{Repo: repo}, Config{}, logger.NewNop())
	ctx := context.Background()
	single := &cirun.Run{ID: shared.NewID(), Status: cirun.StatusEvaluated, AuthTokenHash: []byte("h")}
	if err := s.reopenForAttempt(ctx, single); err != nil || repo.opened != nil || single.Status != cirun.StatusEvaluated {
		t.Fatalf("a single run was opened: %v", err)
	}
	agg := &cirun.Run{ID: shared.NewID(), Status: cirun.StatusEvaluated, Aggregate: true, AuthTokenHash: []byte("h2")}
	if err := s.reopenForAttempt(ctx, agg); err != nil || string(repo.opened) != "h2" || agg.Status != cirun.StatusRunning {
		t.Fatalf("aggregate run: status %s opened %q %v", agg.Status, repo.opened, err)
	}
	repo.reopened, repo.opened = false, nil
	stale := &cirun.Run{ID: shared.NewID(), Status: cirun.StatusEvaluated, Aggregate: true, AuthTokenHash: []byte("h3")}
	if err := s.reopenForAttempt(ctx, stale); err != nil || stale.Status != cirun.StatusEvaluated {
		t.Fatalf("a token of the judged attempt opened the run: %v", err)
	}
}

// A verdict says the App check decides it only for a GitHub run on a
// verified commit of an account with an active installation; any doubt
// leaves the job's own exit in charge (fail closed).
func TestVerdictDecidedBy(t *testing.T) {
	tenant := shared.NewID()
	ctx := context.Background()
	s := NewService(Deps{Repo: &rerequestRepo{}}, Config{}, logger.NewNop())
	run := cirun.Run{TenantID: tenant, Repository: "github.com/acme/api", CommitVerified: true, PullRequest: "7"}
	if got := s.decidedBy(ctx, &run); got != "" {
		t.Fatalf("without installations: %q", got)
	}
	s.SetCheckInstallations(fakeInstalls{tenant: tenant})
	if got := s.decidedBy(ctx, &run); got != DecidedByGitHubCheck {
		t.Fatalf("installed: %q", got)
	}
	for name, mod := range map[string]func(*cirun.Run){
		"unverified":     func(r *cirun.Run) { r.CommitVerified = false },
		"fork base":      func(r *cirun.Run) { r.Fork, r.PullRequest = true, "" },
		"no install":     func(r *cirun.Run) { r.Repository = "github.com/other/api" },
		"another tenant": func(r *cirun.Run) { r.TenantID = shared.NewID() },
		"gitlab":         func(r *cirun.Run) { r.Repository = "gitlab.example.com/acme/api" },
	} {
		r := run
		mod(&r)
		if got := s.decidedBy(ctx, &r); got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// One pending job per cause, subject and person: a second decider, a check
// re-run or an owner's release never replaces another pending re-judge (and
// so never drops a release or credits the wrong person); one person's
// burst on one subject still coalesces. The job's subject travels in the
// payload, its tenant only in the row.
func TestRejudgeJobKeys(t *testing.T) {
	tenant, finding, run := shared.NewID(), shared.NewID(), shared.NewID()
	alice, bob := shared.NewID().String(), shared.NewID().String()
	a1 := RejudgeJob(tenant, RejudgeCauseFinding, finding, alice, false)
	a2 := RejudgeJob(tenant, RejudgeCauseFinding, finding, alice, false)
	b := RejudgeJob(tenant, RejudgeCauseFinding, finding, bob, false)
	if a1.SubjectID != a2.SubjectID {
		t.Fatal("one person's burst on one finding does not coalesce")
	}
	if a1.SubjectID == b.SubjectID {
		t.Fatal("a second decider replaces the first one's job")
	}
	rel := RejudgeJob(tenant, RejudgeCauseRelease, run, alice, true)
	rr := RejudgeJob(tenant, RejudgeCauseRerequest, run, "", false)
	if rel.SubjectID == rr.SubjectID {
		t.Fatal("a check re-run replaces a pending release")
	}
	for _, j := range []durablejob.Job{a1, b, rel, rr} {
		req, err := ParseRejudgeJob(durablejob.Claimed{Job: j})
		if err != nil || req.TenantID != tenant {
			t.Fatalf("parse %+v: %+v %v", j, req, err)
		}
		if want := map[string]shared.ID{RejudgeCauseFinding: finding, RejudgeCauseRelease: run, RejudgeCauseRerequest: run}[req.Cause]; req.SubjectID != want {
			t.Fatalf("%s: subject %s, want %s", req.Cause, req.SubjectID, want)
		}
	}
	if req, _ := ParseRejudgeJob(durablejob.Claimed{Job: b}); req.ActorID == nil || req.ActorID.String() != bob {
		t.Fatal("the decider was lost")
	}
	if req, _ := ParseRejudgeJob(durablejob.Claimed{Job: rr}); req.ActorID != nil || req.breakerActor() != cirun.NoPersonActorID {
		t.Fatal("a check re-run is not counted as no person")
	}
}
