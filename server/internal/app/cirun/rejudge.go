package cirun

// Re-judging the CI runs of a pull request head after a final decision in
// the platform, so the merge request the gate blocked opens without a new
// push (docs/rfcs/RFC-077-ci-enforced-gate-and-pr-feedback.md, "Verdict
// revisions"; docs/architecture/ci-gate-rejudge.md).
//
// The unit is the commit, not the run: the check of a commit is the
// strictest of every pipeline's latest verdict on it, so a decision
// re-judges every failing run on the pull request's head and the commit
// reopens only when none fails any more.
//
// Threat model: a re-judge can open a merge request, so it must never be a
// way around the gate.
//   - Only final decisions count: the gate reads the finding's status and
//     the approved, unexpired suppression rules (cirun.Decision); a pending
//     request changes neither.
//   - Everything but the decisions is the first verdict's (JudgeSnapshot):
//     the policy as applied, the baseline comparison and the run's own
//     failures (scan failure, upload not applied, missing or failed
//     capability, too many findings), which a re-judge therefore never
//     clears. A run without a usable snapshot is never re-judged.
//   - A new push never inherits a pass: only the commit of a pull request's
//     latest run is re-judged, and only while the code host says the
//     request is open and that commit is still its head. Forks, unverified
//     commits and runs judged more than 14 days ago are never re-judged; a
//     commit with a run being judged again (a fresh attempt) waits for it.
//   - Tenant isolation: the tenant is the durable job row's, which the
//     decision wrote from its own authenticated tenant, never the payload's;
//     every query is scoped by it.
//   - Abuse of a stolen account: each person's serious reopens are limited
//     per hour (circuit breaker); past it the person is paused, owners are
//     told, and their reopens are held, never dropped, until an owner
//     resumes them. A reopen that unblocks a secret, a known-exploited or a
//     critical finding is announced to owners and administrators, every
//     revision is audited, and the organization can turn re-judging off.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/durablejob"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/suppression"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// HeadChecker tells whether a pull or merge request run judged the request
// as it stands now on the code host: the request is open and the run's
// commit is its head (DecorationJob.HeadIsCurrent).
type HeadChecker interface {
	HeadIsCurrent(ctx context.Context, run *cirun.Run) (bool, error)
}

// SuppressionRuleReader reads one of the tenant's suppression rules.
type SuppressionRuleReader interface {
	FindByID(ctx context.Context, tenantID, id shared.ID) (*suppression.Rule, error)
}

// SetHeadChecker enables re-judging: without a code-host check nothing is
// re-judged (a new push could otherwise inherit a pass).
func (s *Service) SetHeadChecker(h HeadChecker) { s.heads = h }

// SetSuppressionRuleReader lets an approved suppression rule re-judge runs.
func (s *Service) SetSuppressionRuleReader(r SuppressionRuleReader) { s.ruleReader = r }

// SetRejudgeQueue lets a re-run of the gate check and an owner's resume
// queue re-judges.
func (s *Service) SetRejudgeQueue(q *RejudgeQueue) { s.rejudgeQueue = q }

// metaRepository names the repository in an alert's metadata.
const metaRepository = "repository"

// Re-judge causes (the payload of a ci_rejudge durable job).
const (
	RejudgeCauseFinding         = "finding"
	RejudgeCauseSuppressionRule = "suppression_rule"
	// RejudgeCauseRerequest: a developer re-ran the gate check on the code
	// host; the subject is a run of the pull request.
	RejudgeCauseRerequest = "rerequest"
	// RejudgeCauseRelease: an owner resumed a paused person; the subject is
	// a run on the held commit.
	RejudgeCauseRelease = "release"
)

// RejudgeRequest is one re-judge to run.
type RejudgeRequest struct {
	TenantID shared.ID
	Cause    string
	// SubjectID is the decided finding, the approved suppression rule, or a
	// run of the pull request (rerequest, release).
	SubjectID shared.ID
	// ActorID is the person whose decision it is (nil: none known; the
	// circuit breaker counts it under cirun.NoPersonActorID).
	ActorID *shared.ID
	// Released: an owner released this person's held reopens.
	Released bool
	// BusySince is when a run being judged on a commit first made this
	// re-judge wait (nil: it has not waited).
	BusySince *time.Time
}

// breakerActor is who the circuit breaker counts a re-judge against: the
// person, or cirun.NoPersonActorID when none is known (a re-run of the
// check, a decision made without a user), so no re-judge escapes it.
func (r RejudgeRequest) breakerActor() shared.ID {
	if r.ActorID != nil {
		return *r.ActorID
	}
	return cirun.NoPersonActorID
}

// RejudgeResult counts what happened to the pull request heads.
type RejudgeResult struct {
	Commits   int
	Reopened  int
	Unchanged int
	Stale     int
	Held      int
	Busy      int
}

// Outcomes of one commit.
const (
	rejudgeReopened  = "reopened"
	rejudgeRevised   = "revised"
	rejudgeUnchanged = "unchanged"
	rejudgeStale     = "stale"
	rejudgeHeld      = "held"
	rejudgeBusy      = "busy"
)

// busyRetry is how long a re-judge waits for a run being judged on the
// commit (a new scan in flight) before it looks again.
const busyRetry = 5 * time.Minute

// maxBusyWait bounds the waiting: past the pipeline window the sweeper has
// concluded any run left running, so a longer wait means something else.
const maxBusyWait = MaxRunContinuation + time.Hour

// Rejudge re-judges the pull request heads one request may reopen. An error
// means a retry may help (the job is retried); outcomes that will not
// change are counted, not returned. A commit with a run being judged waits
// for it: the re-judge is queued again (busyRetry later, at most
// maxBusyWait), so the commit never goes green while a scan is in flight
// and the decision is not lost.
func (s *Service) Rejudge(ctx context.Context, req RejudgeRequest) (RejudgeResult, error) {
	var res RejudgeResult
	if req.TenantID.IsZero() || req.SubjectID.IsZero() {
		return res, nil
	}
	on, err := s.repo.ReopenOnDecision(ctx, req.TenantID)
	if err != nil {
		return res, fmt.Errorf("read the re-judge switch: %w", err)
	}
	if !on || s.heads == nil {
		return res, nil
	}
	f, ok, err := s.rejudgeFilter(ctx, req)
	if err != nil || !ok {
		return res, err
	}
	keys, err := s.repo.RejudgeCommits(ctx, req.TenantID, f)
	if err != nil {
		return res, fmt.Errorf("find pull requests to re-judge: %w", err)
	}
	res.Commits = len(keys)
	var firstErr error
	for _, key := range keys {
		out, err := s.rejudgeCommit(ctx, req, key)
		if err != nil {
			s.log.Warn("ci re-judge failed", "repository_asset_id", key.RepositoryAssetID.String(),
				"error", logger.SanitizeError(err))
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		switch out {
		case rejudgeReopened:
			res.Reopened++
		case rejudgeStale:
			res.Stale++
		case rejudgeHeld:
			res.Held++
		case rejudgeBusy:
			res.Busy++
		default:
			res.Unchanged++
		}
	}
	if res.Busy > 0 {
		s.waitForBusy(ctx, req)
	}
	return res, firstErr
}

// waitForBusy queues the request again for the commits that were busy (the
// others are unchanged by it, so looking at them again is idempotent).
func (s *Service) waitForBusy(ctx context.Context, req RejudgeRequest) {
	now := s.now().UTC()
	since := now
	if req.BusySince != nil {
		since = *req.BusySince
	}
	if now.Sub(since) > maxBusyWait {
		s.log.Warn("ci re-judge gave up waiting for a run being judged", "cause", req.Cause,
			"subject_id", req.SubjectID.String())
		return
	}
	if s.rejudgeQueue == nil {
		return
	}
	s.rejudgeQueue.requeue(ctx, req, since, busyRetry)
}

// rejudgeFilter turns the request into the heads to look at; ok false:
// nothing to re-judge (an unknown cause, a rule that does not apply now).
func (s *Service) rejudgeFilter(ctx context.Context, req RejudgeRequest) (cirun.RejudgeFilter, bool, error) {
	f := cirun.RejudgeFilter{Since: s.now().UTC().Add(-cirun.RejudgeWindow), Limit: cirun.MaxRejudgeCommits}
	id := req.SubjectID
	switch req.Cause {
	case RejudgeCauseFinding:
		f.FindingID = &id
	case RejudgeCauseRerequest, RejudgeCauseRelease:
		f.RunID = &id
	case RejudgeCauseSuppressionRule:
		if s.ruleReader == nil {
			return f, false, nil
		}
		rule, err := s.ruleReader.FindByID(ctx, req.TenantID, req.SubjectID)
		if errors.Is(err, shared.ErrNotFound) || errors.Is(err, suppression.ErrRuleNotFound) || (err == nil && rule == nil) {
			return f, false, nil
		}
		if err != nil {
			return f, false, fmt.Errorf("read suppression rule: %w", err)
		}
		// Only a rule that applies now: approved and unexpired.
		if rule.TenantID() != req.TenantID || !rule.IsActive() {
			return f, false, nil
		}
		f.AssetID = rule.AssetID()
		f.AnyRepository = f.AssetID == nil
	default:
		return f, false, nil
	}
	return f, true, nil
}

// eligible: a failing run a re-judge may revise.
func eligible(r *cirun.Run, tenantID shared.ID) bool {
	return r.TenantID == tenantID && r.Status == cirun.StatusEvaluated && r.Verdict == cirun.VerdictFail &&
		!r.Fork && r.CommitVerified && r.PullRequest != ""
}

// rejudgeCommit re-judges every failing run on one pull request head.
func (s *Service) rejudgeCommit(ctx context.Context, req RejudgeRequest, key cirun.CommitKey) (string, error) {
	runs, err := s.repo.CommitRuns(ctx, req.TenantID, key)
	if err != nil {
		return "", fmt.Errorf("read the runs on the commit: %w", err)
	}
	// A cheap look first: no code-host call and no lock when the decisions
	// open none of the runs.
	var opens []*cirun.Run
	for i := range runs {
		run := &runs[i]
		if run.Status != cirun.StatusEvaluated {
			return rejudgeBusy, nil
		}
		if !eligible(run, req.TenantID) {
			continue
		}
		snap, err := s.runSnapshot(ctx, run)
		if errors.Is(err, cirun.ErrNotRejudgeable) {
			continue
		}
		if err != nil {
			return "", err
		}
		gv, _, err := s.rejudgeVerdict(ctx, run, snap)
		if errors.Is(err, cirun.ErrNotRejudgeable) {
			continue
		}
		if err != nil {
			return "", err
		}
		if gv.Verdict == cirun.VerdictPass {
			opens = append(opens, run)
		}
	}
	if len(opens) == 0 {
		return rejudgeUnchanged, nil
	}
	// Every run that would open must still be on the request's open head.
	for _, run := range opens {
		current, err := s.heads.HeadIsCurrent(ctx, run)
		if err != nil {
			return "", fmt.Errorf("check the pull request head: %w", err)
		}
		if !current {
			return rejudgeStale, nil
		}
	}
	type change struct {
		run      cirun.Run
		previous string
		decided  []shared.ID
	}
	var changes map[shared.ID]change
	out, err := s.repo.AppendCommitRevisions(ctx, req.TenantID, key, cirun.CommitRejudge{
		ActorID: ptr(req.breakerActor()), ReopenLimit: cirun.DefaultReopenLimit, Released: req.Released,
		Build: func(locked []cirun.Run) (*cirun.CommitRevisions, error) {
			changes = map[shared.ID]change{}
			built := &cirun.CommitRevisions{}
			for i := range locked {
				run := &locked[i]
				if !eligible(run, req.TenantID) {
					continue
				}
				rev, prev, decided, err := s.rejudgeRevision(ctx, run, req)
				if err != nil {
					return nil, err
				}
				if rev == nil {
					continue
				}
				built.Revisions = append(built.Revisions, *rev)
				built.Serious = built.Serious || cirun.SeriousReopen(prev, decided)
				changes[run.ID] = change{run: *run, previous: run.Verdict, decided: decided}
			}
			return built, nil
		},
	})
	if err != nil {
		return "", err
	}
	switch {
	case out.Busy:
		return rejudgeBusy, nil
	case out.Held:
		if out.PausedNow {
			s.reopenPaused(ctx, req, key)
		}
		return rejudgeHeld, nil
	case len(out.Revisions) == 0:
		return rejudgeUnchanged, nil
	}
	var first *cirun.Run
	decided := 0
	for i := range out.Revisions {
		rev := &out.Revisions[i]
		c, ok := changes[rev.RunID]
		if !ok {
			continue
		}
		if first == nil {
			first = &c.run
		}
		decided += len(c.decided)
		s.refreshPipeline(ctx, req.TenantID, c.run.PipelineID)
		s.auditRejudge(ctx, &c.run, req, rev, c.previous, c.decided)
	}
	if !out.Reopened {
		return rejudgeRevised, nil
	}
	if out.Serious && first != nil {
		s.alertSeriousReopen(ctx, first, decided)
	}
	return rejudgeReopened, nil
}

// rejudgeRevision judges one locked run again and builds its next revision;
// nil when it still fails or cannot be re-judged.
func (s *Service) rejudgeRevision(ctx context.Context, run *cirun.Run, req RejudgeRequest) (*cirun.VerdictRevision, cirun.GateVerdict, []shared.ID, error) {
	snap, err := s.runSnapshot(ctx, run)
	if errors.Is(err, cirun.ErrNotRejudgeable) {
		return nil, cirun.GateVerdict{}, nil, nil
	}
	if err != nil {
		return nil, cirun.GateVerdict{}, nil, err
	}
	gv, findings, err := s.rejudgeVerdict(ctx, run, snap)
	if errors.Is(err, cirun.ErrNotRejudgeable) {
		return nil, cirun.GateVerdict{}, nil, nil
	}
	if err != nil || gv.Verdict != cirun.VerdictPass {
		return nil, cirun.GateVerdict{}, nil, err
	}
	var pv Verdict
	if len(run.VerdictDetail) > 0 {
		_ = json.Unmarshal(run.VerdictDetail, &pv)
	}
	now := s.now().UTC()
	counts, ids := cirun.DecidedByDecision(pv.GateVerdict, findings, now)
	// Only a decision opens a run: at least one finding that blocked the
	// previous verdict must carry a final decision now. Anything else that
	// turned the verdict (it cannot be a finding's severity, KEV, EPSS or
	// fix, which the snapshot froze) appends nothing.
	if len(ids) == 0 {
		return nil, cirun.GateVerdict{}, nil, nil
	}
	verdict := &Verdict{RunID: run.ID.String(), GateVerdict: gv, RepoFile: snap.RepoFile, Links: VerdictLinks{
		Run:      s.webURL(run.TenantID, RunPath(run.ID)),
		Findings: s.webURL(run.TenantID, gateFindingsPath(run)),
	}, Revision: &cirun.RevisionView{Number: run.CurrentRevision() + 1, Cause: cirun.RevisionCauseDecision,
		Previous: run.Verdict, At: now, Decided: counts}}
	detail, err := json.Marshal(verdict)
	if err != nil {
		return nil, cirun.GateVerdict{}, nil, err
	}
	decisionIDs := append([]shared.ID{}, ids...)
	if req.Cause == RejudgeCauseSuppressionRule {
		decisionIDs = append(decisionIDs, req.SubjectID)
	}
	actors := []shared.ID{req.breakerActor()}
	return &cirun.VerdictRevision{RunID: run.ID, Verdict: gv.Verdict, Detail: detail, Cause: cirun.RevisionCauseDecision,
		DecisionIDs: decisionIDs, ActorIDs: actors, CreatedAt: now}, pv.GateVerdict, ids, nil
}

func (s *Service) runSnapshot(ctx context.Context, run *cirun.Run) (cirun.JudgeSnapshot, error) {
	raw, err := s.repo.RunSnapshot(ctx, run.TenantID, run.ID)
	if err != nil {
		return cirun.JudgeSnapshot{}, err
	}
	return cirun.ParseJudgeSnapshot(raw)
}

// rejudgeVerdict judges the stored run with the snapshot and the decisions
// as they are now (the same finding, rule and break-glass reads as a CI
// job's evaluation).
func (s *Service) rejudgeVerdict(ctx context.Context, run *cirun.Run, snap cirun.JudgeSnapshot) (cirun.GateVerdict, []cirun.RunFinding, error) {
	findings, err := s.repo.RunFindings(ctx, run.TenantID, run.ID, run.RepositoryAssetID)
	if err != nil {
		return cirun.GateVerdict{}, nil, fmt.Errorf("load run findings: %w", err)
	}
	s.applyActiveRules(ctx, run.TenantID, findings, run.RepositoryAssetID)
	now := s.now().UTC()
	var override *cirun.GateOverride
	if run.CommitVerified {
		if override, err = s.repo.ActiveOverride(ctx, run.TenantID, run.RepositoryAssetID, run.CommitSHA, now); err != nil {
			return cirun.GateVerdict{}, nil, fmt.Errorf("load gate override: %w", err)
		}
	}
	return cirun.Rejudge(snap, findings, override, now, func(id shared.ID) string { return s.findingURL(run.TenantID, id) })
}

func actorOf(req RejudgeRequest) Actor {
	if req.ActorID == nil {
		return Actor{Email: "system"}
	}
	return Actor{UserID: req.ActorID.String()}
}

func (s *Service) auditRejudge(ctx context.Context, run *cirun.Run, req RejudgeRequest, rev *cirun.VerdictRevision, previous string, decided []shared.ID) {
	ids := make([]string, 0, len(decided))
	for _, id := range decided {
		ids = append(ids, id.String())
	}
	ev := auditapp.NewSuccessEvent(auditdom.ActionCIRunRejudged, auditdom.ResourceTypeCIRun, run.ID.String()).
		WithResourceName(run.Repository).
		WithMessage(fmt.Sprintf("CI gate re-judged: %s at %s went from %s to %s (revision %d, %d finding(s) decided)",
			run.Repository, shortSHA(run.CommitSHA), previous, rev.Verdict, rev.Revision, len(decided))).
		WithSeverity(auditdom.SeverityHigh).
		WithMetadata("revision", rev.Revision).
		WithMetadata("previous_verdict", previous).
		WithMetadata("verdict", rev.Verdict).
		WithMetadata("cause", req.Cause).
		WithMetadata("decision_subject", req.SubjectID.String()).
		WithMetadata("finding_ids", ids).
		WithMetadata("reopened", rev.Reopened).
		WithMetadata("commit_sha", run.CommitSHA).
		WithMetadata("pull_request", run.PullRequest)
	if req.Released {
		ev = ev.WithMetadata("released", true)
	}
	s.logAudit(ctx, run.TenantID, actorOf(req), ev)
}

// alertSeriousReopen tells the owners and administrators that a decision
// opened a merge request a serious finding blocked.
func (s *Service) alertSeriousReopen(ctx context.Context, run *cirun.Run, decided int) {
	rid := run.ID
	s.alertAdmins(ctx, run.TenantID, AdminAlert{
		EventType: string(integration.EventTypeCIGateReopened), Severity: notificationdom.SeverityHigh,
		Title: "Merge request reopened by a decision: " + run.Repository,
		Body: fmt.Sprintf("A decision in the platform opened pull request %s of %s at %s: %d finding(s) that blocked it, among them a secret, a known-exploited or a critical finding, no longer count.",
			plain(run.PullRequest, 32), run.Repository, shortSHA(run.CommitSHA), decided),
		URL: RunPath(run.ID), Aggregate: "ci_run", AggregateID: &rid,
		Metadata: map[string]any{alertActionKey: "reopened", metaRepository: run.Repository, "pull_request": run.PullRequest,
			"decided": decided},
	})
}

// reopenPaused records and announces that a person's reopens are held
// (circuit breaker).
func (s *Service) reopenPaused(ctx context.Context, req RejudgeRequest, key cirun.CommitKey) {
	who := req.breakerActor().String()
	s.logAudit(ctx, req.TenantID, actorOf(req),
		auditapp.NewSuccessEvent(auditdom.ActionCIReopenPaused, auditdom.ResourceTypeCISettings, who).
			WithSeverity(auditdom.SeverityHigh).
			WithMessage(fmt.Sprintf("Decisions of one person reopened %d merge requests with a serious finding within an hour: their reopens are held until an owner resumes them",
				cirun.DefaultReopenLimit)).
			WithMetadata("user_id", who).
			WithMetadata("limit", cirun.DefaultReopenLimit).
			WithMetadata("repository_asset_id", key.RepositoryAssetID.String()).
			WithMetadata("pull_request", key.PullRequest))
	tid := req.TenantID
	s.alertAdmins(ctx, req.TenantID, AdminAlert{
		EventType: string(integration.EventTypeCIGateReopened), Severity: notificationdom.SeverityHigh,
		Title: "Reopening merge requests paused for one person",
		Body: fmt.Sprintf("One person's decisions reopened %d blocked merge requests with a serious finding within an hour. Their decisions still apply to findings; the merge requests they would reopen wait until an owner resumes them in the CI settings.",
			cirun.DefaultReopenLimit),
		URL: "/ci-cd?view=settings", Aggregate: "ci_settings", AggregateID: &tid,
		Metadata: map[string]any{alertActionKey: "reopen_paused", "user_id": who},
	})
}

// ------------------------------------------------------------- re-run check --

// maxRerequestPullRequests bounds the pull requests one check re-run names.
const maxRerequestPullRequests = 5

// CheckRerequested queues a re-judge of the pull requests a re-run of the
// gate check names (the code host's "Re-run" on the check). Nothing about
// the request decides the verdict: the re-judge reads the platform's own
// decisions, so the worst a re-run can do is ask again. tenantID comes from
// the verified installation, repository is the installation's repository
// ("github.com/owner/name").
func (s *Service) CheckRerequested(ctx context.Context, tenantID shared.ID, repository string, pullRequests []int) error {
	if s.rejudgeQueue == nil || tenantID.IsZero() {
		return nil
	}
	repository = strings.ToLower(repository)
	for i, n := range pullRequests {
		if i == maxRerequestPullRequests {
			break
		}
		if n <= 0 {
			continue
		}
		run, err := s.repo.LatestPullRequestRun(ctx, tenantID, repository, strconv.Itoa(n))
		if errors.Is(err, cirun.ErrRunNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("find the pull request run: %w", err)
		}
		s.rejudgeQueue.RunRerequested(ctx, tenantID, run.ID)
	}
	return nil
}

// -------------------------------------------------------------- queueing --

// DurableEnqueuer queues durable jobs outside a transaction (the decision
// committed just before), due after delay.
type DurableEnqueuer interface {
	Enqueue(ctx context.Context, delay time.Duration, jobs ...durablejob.Job) error
}

// rejudgeCoalesce delays a re-judge so a burst of decisions (a bulk dismiss,
// a second approver right after the first) is judged once per subject.
const rejudgeCoalesce = 20 * time.Second

// RejudgePayload is the payload of a ci_rejudge job. It never names a
// tenant: the tenant is the job row's.
type RejudgePayload struct {
	Cause string `json:"cause"`
	// Subject is the finding, rule or run the job is about (the row's
	// subject_id is the job's key, see rejudgeJobKey).
	Subject string `json:"subject,omitempty"`
	ActorID string `json:"actor_id,omitempty"`
	// Released: an owner released the actor's held reopens.
	Released bool `json:"released,omitempty"`
	// BusySince: the job waits for a run being judged since then.
	BusySince *time.Time `json:"busy_since,omitempty"`
}

// rejudgeJobNamespace keys ci_rejudge jobs.
var rejudgeJobNamespace = uuid.MustParse("6f3a7c52-1d2e-4b8a-9c41-5e0d2b7a9f13")

// rejudgeJobKey is the durable job's subject_id: one pending job per cause,
// subject and person. Coalescing a burst of one person's decisions keeps
// working, but a second person's decision, a check re-run or an owner's
// release never replaces another pending job (and its person or release).
func rejudgeJobKey(cause string, subject shared.ID, actorID string, released bool) shared.ID {
	key := cause + "|" + subject.String() + "|" + actorID
	if released {
		key += "|released"
	}
	return shared.MustIDFromString(uuid.NewSHA1(rejudgeJobNamespace, []byte(key)).String())
}

// RejudgeJob builds one ci_rejudge job.
func RejudgeJob(tenantID shared.ID, cause string, subject shared.ID, actorID string, released bool) durablejob.Job {
	if _, err := uuid.Parse(actorID); err != nil {
		actorID = ""
	}
	p := RejudgePayload{Cause: cause, Subject: subject.String(), ActorID: actorID, Released: released}
	b, _ := json.Marshal(p)
	return durablejob.Job{Kind: durablejob.KindCIRejudge, TenantID: tenantID,
		SubjectID: rejudgeJobKey(cause, subject, actorID, released), Payload: string(b)}
}

// RejudgeQueue queues a re-judge after each final decision. Best effort: the
// decision is committed; a job that could not be queued leaves the merge
// request blocked until its next pipeline run (fail closed), and is logged.
type RejudgeQueue struct {
	store DurableEnqueuer
	log   *logger.Logger
}

// NewRejudgeQueue creates the queue.
func NewRejudgeQueue(store DurableEnqueuer, log *logger.Logger) *RejudgeQueue {
	if log == nil {
		log = logger.NewNop()
	}
	return &RejudgeQueue{store: store, log: log.With("component", "ci-rejudge-queue")}
}

// FindingsDecided queues a re-judge for each finding whose status became a
// decision the gate honors (false positive, duplicate, accepted). Only
// applied status moves are passed here, so a pending request queues none.
func (q *RejudgeQueue) FindingsDecided(ctx context.Context, tenantID shared.ID, actorID string, findingIDs []shared.ID) {
	if q == nil || q.store == nil || len(findingIDs) == 0 {
		return
	}
	jobs := make([]durablejob.Job, 0, len(findingIDs))
	for _, id := range findingIDs {
		jobs = append(jobs, RejudgeJob(tenantID, RejudgeCauseFinding, id, actorID, false))
	}
	if err := q.store.Enqueue(ctx, rejudgeCoalesce, jobs...); err != nil {
		q.log.Warn("ci re-judge not queued", "count", len(jobs), "error", logger.SanitizeError(err))
	}
}

// RuleApproved queues a re-judge for a suppression rule that became
// approved (every required approval given).
func (q *RejudgeQueue) RuleApproved(ctx context.Context, tenantID, ruleID, approvedBy shared.ID) {
	q.enqueue(ctx, rejudgeCoalesce, RejudgeJob(tenantID, RejudgeCauseSuppressionRule, ruleID, approvedBy.String(), false))
}

// RunRerequested queues a re-judge of the head of the run's pull request.
func (q *RejudgeQueue) RunRerequested(ctx context.Context, tenantID, runID shared.ID) {
	q.enqueue(ctx, rejudgeCoalesce, RejudgeJob(tenantID, RejudgeCauseRerequest, runID, "", false))
}

// requeue queues a request again after delay, marked as waiting since.
func (q *RejudgeQueue) requeue(ctx context.Context, req RejudgeRequest, since time.Time, delay time.Duration) {
	actor := ""
	if req.ActorID != nil {
		actor = req.ActorID.String()
	}
	job := RejudgeJob(req.TenantID, req.Cause, req.SubjectID, actor, req.Released)
	var p RejudgePayload
	_ = json.Unmarshal([]byte(job.Payload), &p)
	p.BusySince = &since
	b, _ := json.Marshal(p)
	job.Payload = string(b)
	q.enqueue(ctx, delay, job)
}

func (q *RejudgeQueue) enqueue(ctx context.Context, delay time.Duration, job durablejob.Job) {
	if q == nil || q.store == nil {
		return
	}
	if err := q.store.Enqueue(ctx, delay, job); err != nil {
		q.log.Warn("ci re-judge not queued", "cause", job.Kind, "error", logger.SanitizeError(err))
	}
}

// ParseRejudgeJob turns a claimed ci_rejudge job into a request; the tenant
// is the job row's, never the payload's.
func ParseRejudgeJob(j durablejob.Claimed) (RejudgeRequest, error) {
	var p RejudgePayload
	if err := json.Unmarshal([]byte(j.Payload), &p); err != nil {
		return RejudgeRequest{}, fmt.Errorf("%w: ci_rejudge payload", shared.ErrValidation)
	}
	req := RejudgeRequest{TenantID: j.TenantID, Cause: p.Cause, SubjectID: j.SubjectID, Released: p.Released, BusySince: p.BusySince}
	if p.Subject != "" {
		id, err := shared.IDFromString(p.Subject)
		if err != nil {
			return RejudgeRequest{}, fmt.Errorf("%w: ci_rejudge subject", shared.ErrValidation)
		}
		req.SubjectID = id
	}
	if p.ActorID != "" {
		id, err := shared.IDFromString(p.ActorID)
		if err != nil {
			return RejudgeRequest{}, fmt.Errorf("%w: ci_rejudge actor", shared.ErrValidation)
		}
		req.ActorID = &id
	}
	// Only a release names a released actor.
	if req.Released && (req.Cause != RejudgeCauseRelease || req.ActorID == nil) {
		return RejudgeRequest{}, fmt.Errorf("%w: ci_rejudge release", shared.ErrValidation)
	}
	return req, nil
}

func ptr[T any](v T) *T { return &v }
