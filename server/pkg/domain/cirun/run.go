package cirun

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// TokenPrefix starts every run upload token, so a leaked one is recognizable
// by secret scanners and never confused with a sensor or API key.
const TokenPrefix = "octci_"

// TokenTTL is how long a run upload token lives (at most 15 minutes, RFC-051).
const TokenTTL = 15 * time.Minute

// MaxRunFindings caps the findings one run may record for the gate.
const MaxRunFindings = 100_000

// MaxRunReports caps the reports one run may upload (each tool sends one or
// a few; a run sending more is looping or abusing its token).
const MaxRunReports = 200

// MaxPipelineRunsPerHour caps the runs one pipeline may start in an hour
// (every job of every pipeline run is a run; matrix builds included, this is
// far above normal use). Beyond it the exchange is refused and audited. A
// trust configuration may set its own cap (Rules.MaxRunsPerHour) between
// MinRunsPerHourCap and MaxRunsPerHourCap.
const MaxPipelineRunsPerHour = 300

// Bounds of a trust configuration's own runs-per-hour cap.
const (
	MinRunsPerHourCap = 10
	MaxRunsPerHourCap = 5000
)

// ErrRunReportCap refuses a report beyond MaxRunReports.
// ErrRunEvaluated: the run already has its verdict; the first verdict is final.
var ErrRunEvaluated = fmt.Errorf("%w: the CI run already has a verdict", shared.ErrConflict)

var ErrRunReportCap = fmt.Errorf("%w: a CI run accepts at most %d reports", shared.ErrConflict, MaxRunReports)

// ErrRunChanged: a report was recorded while the verdict was computed, so
// the verdict did not see it; the caller judges the run again.
// ErrRunUploadsPending: a verdict was refused because an upload of the run
// was accepted and is not applied yet.
var ErrRunUploadsPending = fmt.Errorf("%w: the CI run has uploads still being applied", shared.ErrConflict)

var ErrRunChanged = fmt.Errorf("%w: the CI run recorded a report while it was judged", shared.ErrConflict)

// Run statuses.
const (
	StatusRunning   = "running"
	StatusEvaluated = "evaluated"
)

// Verdicts.
const (
	VerdictPass = "pass"
	VerdictFail = "fail"
	// VerdictNone filters runs that have no verdict yet.
	VerdictNone = "none"
)

// Run is one CI pipeline run that exchanged its OIDC token. It is attached
// to a repository asset and is never a sensor.
type Run struct {
	ID                shared.ID
	TenantID          shared.ID
	TrustConfigID     *shared.ID
	RepositoryAssetID shared.ID
	Provider          Provider
	Issuer            string
	// Repository is the canonical repository name (the asset name).
	Repository string
	Ref        string
	Branch     string
	CommitSHA  string
	// CommitVerified: the commit comes from the signed token. A commit the
	// job reported (its provider signs none) never matches a break-glass.
	CommitVerified bool
	// BaseRef is the pull request's base branch (Claims.BaseRef).
	BaseRef string
	// Visibility is the repository's visibility when the job ran
	// (Claims.Visibility), "" when unknown.
	Visibility string
	// Repost: the run was posted before and is posted again only to rewrite
	// its comment, because the repository became public.
	Repost          bool
	PullRequest     string
	DefaultBranch   string
	IsDefaultBranch bool
	Event           string
	Environment     string
	Actor           string
	ExternalRunID   string
	RunAttempt      string
	// ExternalJobID is the CI job that exchanged the token (GitHub
	// check_run_id, GitLab job_id), from the verified claims.
	ExternalJobID string
	// Aggregate marks the run shared by every capability job of one
	// pipeline run: each job joins it with its own upload token
	// (ci_run_tokens) and one final job asks for the verdict.
	Aggregate      bool
	Workflow       string
	PipelineURL    string
	Fork           bool
	TokenHash      []byte
	TokenExpiresAt *time.Time
	Status         string
	Verdict        string
	VerdictDetail  json.RawMessage
	EvaluatedAt    *time.Time
	ReportsCount   int
	FindingsCount  int
	// CloseRefusal is the code of why the last verdict closed no finding,
	// "" when it may close or the run predates it.
	CloseRefusal string
	// PipelineID is the pipeline the run belongs to (nil only for runs that
	// predate pipelines and were not backfilled).
	PipelineID *shared.ID
	// SensorVersion is the runner's version (from its User-Agent; display
	// and health only). ScanFailures is what the runner reported at
	// evaluation (nil before). Tools are the tools its reports declared and
	// TemplateRef the reusable workflow it ran. All are labels.
	SensorVersion string
	ScanFailures  *int
	// CarriedScanFailures are the scanner failures of the verdict before a
	// later attempt re-opened the run; they count until a report arrives.
	CarriedScanFailures int
	// CarriedFailedCapabilities failed in an earlier attempt of the pipeline
	// run; each keeps failing the run until a report of that capability
	// arrives.
	CarriedFailedCapabilities []string
	Tools                     []ToolLabel
	TemplateRef               string
	// DecorationState is where posting the verdict to the code host stands
	// (Decoration* constants, "" when nothing was queued); DecorationDetail
	// a short fixed explanation (never raw code-host text).
	DecorationState  string
	DecorationDetail string
	// VerdictRevision is the revision Verdict holds (1 is the first verdict;
	// 0 means judged before revisions existed, read as 1). A decision made
	// in the platform can append later revisions (VerdictRevision type).
	VerdictRevision int
	// VerdictRevisedAt is when a decision last revised the verdict.
	VerdictRevisedAt *time.Time
	// GateJobID is the CI job that asked for the verdict, from the signed
	// token it exchanged ("" when unknown); GateJobRetriedRevision the
	// highest revision whose gate job the platform retried (GitLab).
	GateJobID              string
	GateJobRetriedRevision int
	// TokenJobID is the CI job of the upload token that authenticated this
	// request (verified claim; filled by GetRunByTokenHash, never stored on
	// the run row).
	TokenJobID string
	// AuthTokenHash is the hash of the upload token that authenticated this
	// request (filled by GetRunByTokenHash, never stored on the run row).
	AuthTokenHash []byte
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// CurrentRevision is the revision the run's verdict holds (a run judged
// before revisions existed holds revision 1).
func (r *Run) CurrentRevision() int {
	if r.VerdictRevision < 1 {
		return 1
	}
	return r.VerdictRevision
}

// NewToken returns a fresh upload token and its hash. Only the hash is
// stored.
func NewToken() (token string, hash []byte, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", nil, fmt.Errorf("generate token: %w", err)
	}
	token = TokenPrefix + base64.RawURLEncoding.EncodeToString(b)
	return token, HashToken(token), nil
}

// HashToken is the stored form of an upload token.
func HashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// LooksLikeToken reports whether s has the shape of a run upload token.
func LooksLikeToken(s string) bool {
	return strings.HasPrefix(s, TokenPrefix) && len(s) > len(TokenPrefix)+40 && len(s) < 128
}

// RunFilter narrows a run listing.
type RunFilter struct {
	RepositoryAssetID *shared.ID
	PipelineID        *shared.ID
	Verdict           string
	Provider          string
	// DataScope, when set, limits the listing to runs on assets the user may
	// see (RFC-050).
	DataScope *shared.DataScope
	Page      int
	PerPage   int
}

// RunFinding is one finding a run reported, as the gate reads it.
type RunFinding struct {
	ID          shared.ID
	Fingerprint string
	Title       string
	RuleID      string
	Severity    string
	Status      string
	FindingType string
	// Source is the finding's technique (sast, sca, secret, iac, container).
	Source string
	// ToolName is the finding's tool, for suppression rules that name one.
	ToolName  string
	FilePath  string
	StartLine int
	IsInKEV   bool
	EPSSScore *float64
	// FixAvailable: a fix is known (vulnerability.KnownFixes).
	FixAvailable bool
	// Package, PackageVersion and PackageType are the vulnerable component of
	// a dependency or image finding ("" when not known); FixedVersions the
	// versions that fix the finding.
	Package        string
	PackageVersion string
	PackageType    string
	FixedVersions  []string
	Suppressed     bool
	// SuppressedBy names the approved rule that covers the finding (set by
	// the gate when an active rule matches; "" otherwise).
	SuppressedBy string
	// ExceptionShort: an active rule matches the finding and was approved by
	// too few people to cover it, so it counts. ShortException names that
	// rule: for the console only, never stored in a verdict.
	ExceptionShort bool
	ShortException string
	// PriorityClass, ExploitValidated, CrownJewel and InternetExposed say how
	// many people a rule needs to cover the finding.
	PriorityClass       string
	ExploitValidated    bool
	CrownJewel          bool
	InternetExposed     bool
	AcceptanceExpiresAt *time.Time
	FirstDetectedAt     *time.Time
	LastReopenedAt      *time.Time
	// CreatedAt is when the platform first stored the finding.
	CreatedAt time.Time
	// SecretValid is the validation result of a secret finding (nil: not
	// validated); SecretType its kind; SecretFingerprint the keyed
	// fingerprint of the secret (the secret's identity across repositories).
	SecretValid       *bool
	SecretType        string
	SecretFingerprint string
}

// IsVulnerability reports whether the finding is a vulnerability of a
// dependency or an image (sca, container), the kind a fixed version solves.
func (f RunFinding) IsVulnerability() bool {
	switch strings.ToLower(f.Source) {
	case "sca", "container":
		return true
	}
	return strings.EqualFold(f.FindingType, "vulnerability")
}

// Decoration states: posting a run's verdict to the code host (RFC-077).
const (
	DecorationPending = "pending"
	DecorationPosting = "posting"
	DecorationPosted  = "posted"
	DecorationSkipped = "skipped"
	DecorationFailed  = "failed"
	// DecorationRetry asks FinishDecoration to queue the run again.
	DecorationRetry = "retry"
	// MaxDecorationAttempts bounds the posting attempts of one run. With the
	// backoff of ClaimDecorations (30 s doubling, at most 30 min apart) the
	// attempts span about an hour, past a GitHub rate-limit window.
	MaxDecorationAttempts = 8
)

// CommitVerdict is the latest verdict of one pipeline on a commit of a
// repository. The gate check of a commit is judged over all of them, so a
// second run on the same commit (another workflow, a re-run) cannot replace
// a failing verdict with a passing one.
type CommitVerdict struct {
	RunID     shared.ID
	Verdict   string
	WouldFail bool
}
