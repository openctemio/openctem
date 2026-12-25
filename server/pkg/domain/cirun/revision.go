package cirun

// Verdict revisions and re-judging a stored run after a decision
// (docs/rfcs/RFC-077-ci-enforced-gate-and-pr-feedback.md, "Verdict
// revisions").
//
// A run's first verdict is revision 1 and never changes. When a person makes
// a final decision in the platform (a finding marked false positive or
// duplicate, a risk accepted with an end date, a suppression rule approved),
// the platform judges the run again on the findings it stored, with the
// decisions as they are now and with everything else exactly as the first
// verdict saw it (JudgeSnapshot): the policy as applied, the baseline
// comparison, and the run's own failures. Nothing the CI job sends takes
// part, and a policy change is not a decision: it applies to the next run.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/durablejob"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Revision causes.
const (
	// RevisionCauseEvaluate: a CI job asked for the verdict.
	RevisionCauseEvaluate = "evaluate"
	// RevisionCauseDecision: a decision in the platform re-judged the run.
	RevisionCauseDecision = "decision"
)

// SnapshotVersion is the version of JudgeSnapshot this code writes; a
// snapshot of another version is not re-judged (fail closed). Version 2
// freezes the judged findings.
const SnapshotVersion = 2

// MaxSnapshotFindings bounds the findings a snapshot freezes. A run that
// judged more is not re-judged (its snapshot is incomplete).
const MaxSnapshotFindings = 5_000

// NoPersonActorID stands for re-judges no person asked for (a re-run of
// the check on the code host, a decision made without a user): the circuit
// breaker counts and holds them under this id, so they are limited like a
// person's, and an owner resumes them the same way.
var NoPersonActorID = shared.MustIDFromString("00000000-0000-4000-8000-0000000c1a00")

// MaxSnapshotNewFingerprints bounds the new fingerprints a snapshot keeps. A
// run with more new findings is not re-judged: its snapshot is marked
// incomplete and the developer pushes or re-runs as before.
const MaxSnapshotNewFingerprints = 10_000

// RejudgeWindow is how long after its verdict a run may be re-judged.
const RejudgeWindow = 14 * 24 * time.Hour

// MaxRejudgeCommits bounds the pull request heads one decision re-judges.
const MaxRejudgeCommits = 500

// DefaultReopenLimit is how many blocked merge requests with a serious
// blocking reason (a secret, a known-exploited or a critical finding) one
// person's decisions may reopen in an hour; past it the circuit breaker
// pauses the person and holds their reopens for an owner.
const DefaultReopenLimit = 20

// SnapshotPolicy is the part of the gate policy Evaluate reads, as it was
// applied to the run (after the repository file tightened it).
type SnapshotPolicy struct {
	Mode                 string      `json:"mode"`
	FailOnSeverity       string      `json:"fail_on_severity"`
	NewFindingsOnly      bool        `json:"new_findings_only"`
	FailOnKEV            bool        `json:"fail_on_kev"`
	EPSSThreshold        *float64    `json:"epss_threshold,omitempty"`
	FixableOnly          bool        `json:"fixable_only,omitempty"`
	BaselineSecretsBlock bool        `json:"baseline_secrets_block"`
	Modes                PolicyModes `json:"modes"`
}

// JudgeSnapshot is everything a run's verdict was computed with besides its
// findings and their decisions.
type JudgeSnapshot struct {
	Version      int            `json:"v"`
	Policy       SnapshotPolicy `json:"policy"`
	PolicySource string         `json:"policy_source"`
	RepoFile     string         `json:"repo_file,omitempty"`
	// AllNew: no baseline was known, every finding counted as new.
	AllNew bool `json:"all_new"`
	// NewFingerprints are the findings the change introduced (when not
	// AllNew). Incomplete: more than MaxSnapshotNewFingerprints, so the run
	// cannot be re-judged.
	NewFingerprints     []string   `json:"new_fingerprints,omitempty"`
	Incomplete          bool       `json:"incomplete,omitempty"`
	BaselineBranch      string     `json:"baseline_branch,omitempty"`
	BaselineKnown       bool       `json:"baseline_known"`
	BaselineSetAt       *time.Time `json:"baseline_set_at,omitempty"`
	BaselineEstablished bool       `json:"baseline_established,omitempty"`
	BaselineDueAt       *time.Time `json:"baseline_due_at,omitempty"`
	DefaultBranch       bool       `json:"default_branch"`
	ClosingOff          string     `json:"closing_off,omitempty"`
	OtherScanned        string     `json:"other_scanned,omitempty"`
	// The run's own failures: a re-judge never clears them.
	ScanFailures       int               `json:"scan_failures"`
	UploadsNotApplied  int               `json:"uploads_not_applied"`
	UploadErrors       []string          `json:"upload_errors,omitempty"`
	NoResults          bool              `json:"no_results"`
	FailedCapabilities []CapabilityState `json:"failed_capabilities,omitempty"`
	FindingsOverCap    bool              `json:"findings_over_cap"`
	// MissingCapabilities is what snapshots before ScanGaps held.
	MissingCapabilities []string  `json:"missing_capabilities,omitempty"`
	ScanGaps            []ScanGap `json:"scan_gaps,omitempty"`
	// Findings are the run's findings as the verdict judged them, without
	// their decisions: a re-judge takes only the decisions (status, accepted
	// risk's end, suppression) from the findings as they are now, never a
	// severity, KEV, EPSS or fix change made since.
	Findings []FrozenFinding `json:"findings"`
}

// FrozenFinding is a judged finding without its decision.
type FrozenFinding struct {
	ID                shared.ID  `json:"id"`
	Fingerprint       string     `json:"fp"`
	Title             string     `json:"title,omitempty"`
	RuleID            string     `json:"rule_id,omitempty"`
	Severity          string     `json:"severity"`
	FindingType       string     `json:"type,omitempty"`
	Source            string     `json:"source,omitempty"`
	ToolName          string     `json:"tool,omitempty"`
	FilePath          string     `json:"path,omitempty"`
	StartLine         int        `json:"line,omitempty"`
	IsInKEV           bool       `json:"kev,omitempty"`
	EPSSScore         *float64   `json:"epss,omitempty"`
	FixAvailable      bool       `json:"fix,omitempty"`
	FirstDetectedAt   *time.Time `json:"first_detected_at,omitempty"`
	LastReopenedAt    *time.Time `json:"last_reopened_at,omitempty"`
	SecretValid       *bool      `json:"secret_valid,omitempty"`
	SecretType        string     `json:"secret_type,omitempty"`
	SecretFingerprint string     `json:"secret_fp,omitempty"`
	Package           string     `json:"pkg,omitempty"`
	PackageVersion    string     `json:"pkg_version,omitempty"`
	PackageType       string     `json:"pkg_type,omitempty"`
	FixedVersions     []string   `json:"fixed,omitempty"`
	// Blocked is the reason code the finding failed the gate with ("": it
	// did not, or the snapshot is older than the field).
	Blocked string `json:"blocked,omitempty"`
}

func freeze(f RunFinding) FrozenFinding {
	return FrozenFinding{ID: f.ID, Fingerprint: f.Fingerprint, Title: f.Title, RuleID: f.RuleID, Severity: f.Severity,
		FindingType: f.FindingType, Source: f.Source, ToolName: f.ToolName, FilePath: f.FilePath, StartLine: f.StartLine,
		IsInKEV: f.IsInKEV, EPSSScore: f.EPSSScore, FixAvailable: f.FixAvailable, FirstDetectedAt: f.FirstDetectedAt,
		LastReopenedAt: f.LastReopenedAt, SecretValid: f.SecretValid, SecretType: f.SecretType, SecretFingerprint: f.SecretFingerprint,
		Package: f.Package, PackageVersion: f.PackageVersion, PackageType: f.PackageType, FixedVersions: f.FixedVersions}
}

func (z FrozenFinding) withDecision(live RunFinding) RunFinding {
	return RunFinding{ID: z.ID, Fingerprint: z.Fingerprint, Title: z.Title, RuleID: z.RuleID, Severity: z.Severity,
		FindingType: z.FindingType, Source: z.Source, ToolName: z.ToolName, FilePath: z.FilePath, StartLine: z.StartLine,
		IsInKEV: z.IsInKEV, EPSSScore: z.EPSSScore, FixAvailable: z.FixAvailable, FirstDetectedAt: z.FirstDetectedAt,
		LastReopenedAt: z.LastReopenedAt, SecretValid: z.SecretValid, SecretType: z.SecretType, SecretFingerprint: z.SecretFingerprint,
		Package: z.Package, PackageVersion: z.PackageVersion, PackageType: z.PackageType, FixedVersions: z.FixedVersions,
		Status: live.Status, AcceptanceExpiresAt: live.AcceptanceExpiresAt, Suppressed: live.Suppressed,
		ExceptionShort: live.ExceptionShort}
}

// NewJudgeSnapshot records what in was computed with.
func NewJudgeSnapshot(in GateInput, repoFile string) JudgeSnapshot {
	p := in.Policy
	s := JudgeSnapshot{
		Version: SnapshotVersion,
		Policy: SnapshotPolicy{Mode: p.Mode, FailOnSeverity: p.FailOnSeverity, NewFindingsOnly: p.NewFindingsOnly,
			FailOnKEV: p.FailOnKEV, EPSSThreshold: p.EPSSThreshold, FixableOnly: p.FixableOnly,
			BaselineSecretsBlock: p.BaselineSecretsBlock, Modes: p.Modes},
		PolicySource: in.PolicySource, RepoFile: repoFile,
		AllNew:         in.NewFingerprints == nil,
		BaselineBranch: in.BaselineBranch, BaselineKnown: in.BaselineKnown, BaselineSetAt: in.BaselineSetAt,
		BaselineEstablished: in.BaselineEstablished, BaselineDueAt: in.BaselineDueAt, DefaultBranch: in.DefaultBranch, ClosingOff: in.ClosingOff, OtherScanned: in.OtherScanned,
		ScanFailures: in.ScanFailures, UploadsNotApplied: in.UploadsNotApplied, UploadErrors: in.UploadErrors, NoResults: in.NoResults,
		FailedCapabilities: in.FailedCapabilities, FindingsOverCap: in.FindingsOverCap,
		ScanGaps: in.ScanGaps,
	}
	if len(in.Findings) > MaxSnapshotFindings {
		s.Incomplete = true
	} else {
		s.Findings = make([]FrozenFinding, 0, len(in.Findings))
		for _, f := range in.Findings {
			s.Findings = append(s.Findings, freeze(f))
		}
	}
	if !s.AllNew {
		s.NewFingerprints = make([]string, 0, len(in.NewFingerprints))
		for fp, isNew := range in.NewFingerprints {
			if !isNew {
				continue
			}
			if len(s.NewFingerprints) == MaxSnapshotNewFingerprints {
				s.Incomplete = true
				s.NewFingerprints = nil
				break
			}
			s.NewFingerprints = append(s.NewFingerprints, fp)
		}
	}
	return s
}

// WithBlocked records which findings failed v, the verdict Evaluate computed
// from the same input.
func (s JudgeSnapshot) WithBlocked(v GateVerdict) JudgeSnapshot {
	for i := range s.Findings {
		s.Findings[i].Blocked = v.blocked[s.Findings[i].ID]
	}
	return s
}

// ErrNotRejudgeable: the run has no usable snapshot (judged before
// revisions existed, concluded by the sweeper, or too large).
var ErrNotRejudgeable = fmt.Errorf("%w: the CI run cannot be re-judged", shared.ErrConflict)

// ParseJudgeSnapshot reads a stored snapshot; ErrNotRejudgeable when there
// is none or it cannot be used.
func ParseJudgeSnapshot(raw []byte) (JudgeSnapshot, error) {
	var s JudgeSnapshot
	if len(raw) == 0 {
		return s, ErrNotRejudgeable
	}
	if err := json.Unmarshal(raw, &s); err != nil || s.Version != SnapshotVersion || s.Incomplete {
		return JudgeSnapshot{}, ErrNotRejudgeable
	}
	return s, nil
}

// Input rebuilds the gate input of the snapshot over the run's findings as
// they are now (their decisions included), with the break-glass active now.
func (s JudgeSnapshot) Input(findings []RunFinding, override *GateOverride, now time.Time, findingURL func(shared.ID) string) GateInput {
	var newSet map[string]bool
	if !s.AllNew {
		newSet = make(map[string]bool, len(s.NewFingerprints))
		for _, fp := range s.NewFingerprints {
			newSet[fp] = true
		}
	}
	p := s.Policy
	return GateInput{
		Policy: GatePolicy{Mode: p.Mode, FailOnSeverity: p.FailOnSeverity, NewFindingsOnly: p.NewFindingsOnly,
			FailOnKEV: p.FailOnKEV, EPSSThreshold: p.EPSSThreshold, FixableOnly: p.FixableOnly,
			BaselineSecretsBlock: p.BaselineSecretsBlock, Modes: p.Modes},
		PolicySource: s.PolicySource, Findings: findings, NewFingerprints: newSet,
		BaselineBranch: s.BaselineBranch, BaselineKnown: s.BaselineKnown, BaselineSetAt: s.BaselineSetAt,
		BaselineEstablished: s.BaselineEstablished, BaselineDueAt: s.BaselineDueAt, DefaultBranch: s.DefaultBranch, ClosingOff: s.ClosingOff, OtherScanned: s.OtherScanned,
		ScanFailures: s.ScanFailures, UploadsNotApplied: s.UploadsNotApplied, UploadErrors: s.UploadErrors, NoResults: s.NoResults,
		FailedCapabilities: s.FailedCapabilities, FindingsOverCap: s.FindingsOverCap,
		ScanGaps: s.scanGaps(), Override: override, Now: now, FindingURL: findingURL,
	}
}

// Judged rebuilds the findings the verdict judged with the decisions they
// carry now (live: the run's findings read now). A judged finding that is
// gone (deleted, moved to another asset) makes the run not re-judgeable:
// dropping it could open the run with no decision (fail closed).
func (s JudgeSnapshot) Judged(live []RunFinding) ([]RunFinding, error) {
	byID := make(map[shared.ID]RunFinding, len(live))
	for _, f := range live {
		byID[f.ID] = f
	}
	out := make([]RunFinding, 0, len(s.Findings))
	for _, z := range s.Findings {
		l, ok := byID[z.ID]
		if !ok || l.Fingerprint != z.Fingerprint {
			return nil, ErrNotRejudgeable
		}
		out = append(out, z.withDecision(l))
	}
	return out, nil
}

// Rejudge judges a stored run again: the snapshot's inputs and findings,
// with the decisions the findings carry now (live). Nothing else a finding
// carries now counts (a severity, KEV, EPSS or fix change is not a
// decision), and infrastructure reasons (scan failure, upload not applied,
// no results, capability failed or missing, too many findings) come from
// the snapshot, so they are never cleared. It returns the judged findings
// with their decisions.
func Rejudge(s JudgeSnapshot, live []RunFinding, override *GateOverride, now time.Time, findingURL func(shared.ID) string) (GateVerdict, []RunFinding, error) {
	findings, err := s.Judged(live)
	if err != nil {
		return GateVerdict{}, nil, err
	}
	return Evaluate(s.Input(findings, override, now, findingURL)), findings, nil
}

// RevisionView is what a verdict says about the revision it is. It goes to
// the CI job and the merge request, which may be public: it names no person,
// only the role ("the security team") and counts.
type RevisionView struct {
	Number int    `json:"number"`
	Cause  string `json:"cause"`
	// Previous is the verdict this revision replaced.
	Previous string    `json:"previous,omitempty"`
	At       time.Time `json:"at"`
	// Decided counts, by decision, the findings that blocked the previous
	// verdict and no longer count.
	Decided map[string]int `json:"decided,omitempty"`
}

// VerdictRevision is one stored revision of a run's verdict.
type VerdictRevision struct {
	TenantID    shared.ID
	RunID       shared.ID
	Revision    int
	Verdict     string
	Detail      json.RawMessage
	Cause       string
	DecisionIDs []shared.ID
	ActorIDs    []shared.ID
	// Reopened: the re-judge it belongs to turned the commit's check from
	// failing to passing; Serious: a serious finding blocked it.
	Reopened  bool
	Serious   bool
	CreatedAt time.Time
}

// VerdictRecord is a verdict a CI job's evaluation stores, with what it was
// computed with.
type VerdictRecord struct {
	TenantID           shared.ID
	RunID              shared.ID
	Verdict            string
	Detail             []byte
	At                 time.Time
	ExpectFindings     int
	FailedCapabilities []string
	// Snapshot is the JudgeSnapshot JSON (nil: the run is never re-judged).
	Snapshot []byte
	// GateJobID is the CI job that asked for the verdict ("" keeps the one
	// recorded).
	GateJobID string
}

// RejudgeFilter selects the pull request heads a decision may reopen.
// Exactly one of FindingID, AssetID, AnyRepository or RunID is used.
type RejudgeFilter struct {
	// FindingID: heads where a failing run recorded this finding (on its
	// asset).
	FindingID *shared.ID
	// AssetID: heads of this repository (a suppression rule bound to it).
	AssetID *shared.ID
	// AnyRepository: heads of every repository of the tenant (a rule bound
	// to none).
	AnyRepository bool
	// RunID: the head of this run's pull request, when the run is on it (a
	// re-run of the check, a released hold).
	RunID *shared.ID
	// Since: runs created, and verdicts given or revised, after this time.
	Since time.Time
	Limit int
}

// CommitKey is one pull or merge request head: the unit a re-judge decides,
// since the check of a commit is the strictest of every pipeline on it.
type CommitKey struct {
	RepositoryAssetID shared.ID
	PullRequest       string
	CommitSHA         string
}

// LatestPerPipeline keeps, of runs on one commit, the latest verdict of each
// pipeline (a run without a pipeline is its own), the choice the decoration
// makes when it judges the commit (CommitVerdicts).
func LatestPerPipeline(runs []Run) []Run {
	idx := map[string]int{}
	out := make([]Run, 0, len(runs))
	for _, r := range runs {
		if r.Verdict == "" {
			continue
		}
		key := r.ID.String()
		if r.PipelineID != nil {
			key = r.PipelineID.String()
		}
		i, ok := idx[key]
		if !ok {
			idx[key] = len(out)
			out = append(out, r)
			continue
		}
		if laterVerdict(r, out[i]) {
			out[i] = r
		}
	}
	return out
}

func laterVerdict(a, b Run) bool {
	switch {
	case a.EvaluatedAt == nil:
		return false
	case b.EvaluatedAt == nil:
		return true
	}
	return a.EvaluatedAt.After(*b.EvaluatedAt)
}

// CommitFails reports whether the commit's check fails with the runs'
// verdicts, each replaced by its new revision when revised.
func CommitFails(runs []Run, revised map[shared.ID]string) bool {
	for _, r := range runs {
		v := r.Verdict
		if nv, ok := revised[r.ID]; ok {
			v = nv
		}
		if v == VerdictFail {
			return true
		}
	}
	return false
}

// CommitRevisions is what a re-judge of one commit appends.
type CommitRevisions struct {
	// Revisions are the new revisions, one per revised run (RunID set).
	Revisions []VerdictRevision
	// Serious: a finding the decisions unblock is a secret, a
	// known-exploited or a critical one.
	Serious bool
}

// CommitRejudge is one re-judge of a commit under the row locks of its runs.
type CommitRejudge struct {
	// Build computes the revisions from the locked latest run of each
	// pipeline on the commit; nil or empty: nothing to append.
	Build func(locked []Run) (*CommitRevisions, error)
	// ActorID is the person whose decision this is (nil: none; the breaker
	// does not count it, holds still apply).
	ActorID *shared.ID
	// ReopenLimit is the serious reopens per person and hour (0: no limit).
	ReopenLimit int
	// Released: an owner released the actor's held reopen; the breaker is
	// not counted again for it.
	Released bool
}

// CommitOutcome is what a commit re-judge did.
type CommitOutcome struct {
	Revisions []VerdictRevision
	// Reopened: the commit's check went from failing to passing.
	Reopened bool
	Serious  bool
	// Held: the reopen waits for an owner (the actor is paused, this reopen
	// tripped the breaker, or the commit already has a hold); nothing was
	// appended. PausedNow: this reopen tripped the breaker.
	Held      bool
	PausedNow bool
	// Busy: a run on the commit is being judged again (a fresh attempt):
	// nothing was appended, the attempt decides.
	Busy bool
}

// ReopenPause is a person whose reopens are held.
type ReopenPause struct {
	UserID   shared.ID `json:"user_id"`
	PausedAt time.Time `json:"paused_at"`
	Reopens  int       `json:"reopens"`
	// Held counts the merge requests waiting for an owner.
	Held int `json:"held"`
	// Paused is false for a person an owner resumed whose holds were left
	// (an orphan hold: it blocks nothing, resuming again releases it).
	Paused bool `json:"paused"`
}

// RevisionRepository stores verdict revisions. Every method is
// tenant-scoped.
type RevisionRepository interface {
	// SaveVerdictRecord stores a CI job's verdict like SaveVerdict and
	// appends it as the run's next revision (cause evaluate) with its
	// snapshot and gate job.
	SaveVerdictRecord(ctx context.Context, rec VerdictRecord) error
	// RunSnapshot returns the run's JudgeSnapshot JSON (nil: none).
	RunSnapshot(ctx context.Context, tenantID, runID shared.ID) ([]byte, error)
	// RejudgeCommits returns the pull request heads a decision may reopen:
	// the commit of the latest run of each pull request, on GitHub or
	// GitLab, where a failing, verified, non-fork run with a snapshot
	// matches f, at most f.Limit.
	RejudgeCommits(ctx context.Context, tenantID shared.ID, f RejudgeFilter) ([]CommitKey, error)
	// CommitRuns returns the latest run of each pipeline on the commit.
	CommitRuns(ctx context.Context, tenantID shared.ID, key CommitKey) ([]Run, error)
	// AppendCommitRevisions locks the commit's runs, builds the revisions
	// and, unless the circuit breaker holds the reopen, stores each as its
	// run's current verdict and queues its decoration.
	AppendCommitRevisions(ctx context.Context, tenantID shared.ID, key CommitKey, a CommitRejudge) (CommitOutcome, error)
	// ListVerdictRevisions returns the run's revisions, oldest first.
	ListVerdictRevisions(ctx context.Context, tenantID, runID shared.ID) ([]VerdictRevision, error)
	// MarkGateJobRetried records that the platform retried the run's gate
	// job for revision; false when it already did for it or a later one.
	MarkGateJobRetried(ctx context.Context, tenantID, runID shared.ID, revision int) (bool, error)
	// ReopenOnDecision reads and SetReopenOnDecision writes the tenant's
	// switch.
	ReopenOnDecision(ctx context.Context, tenantID shared.ID) (bool, error)
	SetReopenOnDecision(ctx context.Context, tenantID shared.ID, on bool) error
	// ReopenPauses lists the paused people with their held reopens.
	ReopenPauses(ctx context.Context, tenantID shared.ID) ([]ReopenPause, error)
	// ResumeReopen ends a person's pause and, in the same transaction,
	// releases their holds (an orphan hold of a person no longer paused
	// included), queuing the job release builds for each held run; resumed
	// false when there was neither a pause nor a hold.
	ResumeReopen(ctx context.Context, tenantID, userID, ownerID shared.ID, release func(runID shared.ID) durablejob.Job) (resumed bool, released int, err error)
	// ReopenForAttempt opens an evaluated aggregate run again for the
	// reports of a later attempt, only for an upload token issued after the
	// verdict; false: the token is not a later attempt's.
	ReopenForAttempt(ctx context.Context, tenantID, runID shared.ID, tokenHash []byte) (bool, error)
	// LatestPullRequestRun returns the latest run with a verdict of a pull
	// request of the repository (by its asset name).
	LatestPullRequestRun(ctx context.Context, tenantID shared.ID, repository, pullRequest string) (*Run, error)
}

// BlockedFindings are the findings that failed a verdict, by id, each true
// when it is a serious one: a secret, a known-exploited vulnerability or a
// critical one.
type BlockedFindings map[string]bool

func seriousReason(code, severity string) bool {
	return code == ReasonSecret || code == ReasonKEV || severityRank[strings.ToLower(severity)] >= severityRank["critical"]
}

// Blocked returns the findings that failed the snapshot's verdict prev,
// also those no reason of prev shows. A snapshot older than the field knows
// only what prev lists.
func (s JudgeSnapshot) Blocked(prev GateVerdict) BlockedFindings {
	out := BlockedFindings{}
	for _, z := range s.Findings {
		if z.Blocked != "" {
			out[z.ID.String()] = seriousReason(z.Blocked, z.Severity)
		}
	}
	if len(out) == 0 {
		return blockedByReasons(prev)
	}
	return out
}

func blockedByReasons(prev GateVerdict) BlockedFindings {
	out := BlockedFindings{}
	for _, r := range prev.Reasons {
		if r.FindingID != "" && r.Mode == "" && blockingReason(r.Code) {
			out[r.FindingID] = seriousReason(r.Code, r.Severity)
		}
	}
	return out
}

// DecidedByDecision counts, by decision, the blocked findings that carry a
// decision now (the ids returned too, in order).
func DecidedByDecision(blocked BlockedFindings, findings []RunFinding, now time.Time) (map[string]int, []shared.ID) {
	counts := map[string]int{}
	ids := []shared.ID{}
	for _, f := range findings {
		if _, ok := blocked[f.ID.String()]; !ok {
			continue
		}
		if d := Decision(f, now); d != "" {
			counts[d]++
			ids = append(ids, f.ID)
		}
	}
	return counts, ids
}

// SeriousReopen reports whether reopening a run unblocks a serious finding
// among ids. The owners are told about those.
func SeriousReopen(blocked BlockedFindings, ids []shared.ID) bool {
	for _, id := range ids {
		if blocked[id.String()] {
			return true
		}
	}
	return false
}

func blockingReason(code string) bool {
	switch code {
	case ReasonSecret, ReasonKEV, ReasonEPSS, ReasonSeverity:
		return true
	}
	return false
}
