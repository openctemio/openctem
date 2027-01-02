// Package cirun runs the CI side of the platform: the OIDC token exchange
// that gives a pipeline run a short-lived upload token, the upload of its
// results, and the central gate verdict.
//
// Design: docs/rfcs/RFC-051-ci-runner-identity-and-gate.md.
package cirun

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/oidc"

	"github.com/openctemio/ctis/v2"
)

// ErrExchangeRefused is the only error a caller of Exchange sees for a token
// that is not accepted, whatever the reason: the reason goes to the log and,
// for a verified token, to the tenant's audit log.
var ErrExchangeRefused = errors.New("ci token exchange refused")

// ErrIssuerUnavailable: the token's issuer keys cannot be obtained right now
// (unreachable beyond the stale bound, or a key rotation not yet fetched).
// The token was not claimed; the job may retry it (503 with Retry-After).
var ErrIssuerUnavailable = errors.New("ci token issuer keys unavailable")

// ErrRunnerOutdated refuses an exchange from a runner that reports a version
// below the minimum CI runner release (CI_RUNNER_MIN_VERSION). It is told to
// the caller (only after its token verified and was admitted): the fix is on
// its side. The error returned is a *RunnerOutdatedError.
var ErrRunnerOutdated = errors.New("ci runner older than the minimum supported version")

// RunnerOutdatedError names the runner's version, the minimum and the
// release to pin, so the job can be told exactly what to change.
type RunnerOutdatedError struct {
	Version string
	Min     string
	// Pin is the release the console's snippets pin (the newest), else Min.
	Pin string
}

func (e *RunnerOutdatedError) Error() string { return ErrRunnerOutdated.Error() }
func (e *RunnerOutdatedError) Unwrap() error { return ErrRunnerOutdated }

// errPipelineRate is a pipeline over its configuration's runs-per-hour cap
// (refused as ErrExchangeRefused, audited); pipelineRateError carries the cap.
var errPipelineRate = errors.New("pipeline run rate exceeded")

type pipelineRateError struct{ cap int }

func (e *pipelineRateError) Error() string { return errPipelineRate.Error() }
func (e *pipelineRateError) Unwrap() error { return errPipelineRate }

// errAggregateNoRunID: an aggregate exchange whose token names no pipeline
// run (the key every job of the run shares).
var errAggregateNoRunID = errors.New("aggregate exchange without a pipeline run id")

// ErrReportOutOfScope refuses a report that names an asset other than the
// run's repository.
var ErrReportOutOfScope = fmt.Errorf("%w: a CI run reports only on its own repository", shared.ErrValidation)

// TokenVerifier verifies CI workload tokens (pkg/oidc).
type TokenVerifier interface {
	VerifyWorkloadToken(ctx context.Context, raw string, exp oidc.WorkloadExpectations) (*oidc.WorkloadToken, error)
}

// AssetStore finds and creates the repository asset a run belongs to.
type AssetStore interface {
	GetByID(ctx context.Context, tenantID, id shared.ID) (*asset.Asset, error)
	GetByName(ctx context.Context, tenantID shared.ID, name string) (*asset.Asset, error)
	Create(ctx context.Context, a *asset.Asset) error
}

// BranchStore reads a repository's branches (by repository asset id).
type BranchStore interface {
	GetByName(ctx context.Context, repositoryID shared.ID, name string) (*branch.Branch, error)
	GetDefaultBranch(ctx context.Context, repositoryID shared.ID) (*branch.Branch, error)
}

// BaselineReader reads which findings are open on a branch.
type BaselineReader interface {
	FingerprintsOpenOnBranch(ctx context.Context, tenantID, branchID shared.ID, fingerprints []string) ([]string, error)
	// BranchMayBeBaseline: the branch is the default or a protected one
	// that a person or the code host's own list named (never by its name).
	BranchMayBeBaseline(ctx context.Context, tenantID, branchID shared.ID) (bool, error)
}

// ReportIngester applies a run's report (internal/app/ingest).
type ReportIngester interface {
	IngestForCIRun(ctx context.Context, tenantID, runID shared.ID, repository string, report *ctis.Report, addPackagesOnly bool) (*ingest.Output, error)
}

// BusinessUnits checks that a business unit belongs to the tenant.
type BusinessUnits interface {
	BusinessUnitExists(ctx context.Context, tenantID, id shared.ID) (bool, error)
}

// Auditor writes audit records.
type Auditor interface {
	LogEvent(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) error
}

// Config tunes the service.
type Config struct {
	// WebBaseURL is the web console's address, for the links in a verdict
	// ("" gives relative links).
	WebBaseURL string
	// PipelineCaps bound the pipelines per tenant and per trust
	// configuration (zero values take the defaults).
	PipelineCaps cirun.PipelineCaps
	// Versions is the CI runner release line a runner's version is judged
	// against (CI_RUNNER_LATEST_VERSION, CI_RUNNER_MIN_VERSION). CI runners
	// (openctemio/ci) are versioned apart from sensors, so the sensor's
	// release settings never apply to them.
	Versions cirun.StatusPolicy
	// VersionSource, when set, replaces Versions and is called per use, so
	// a newer release learned from the release feed applies without a
	// restart.
	VersionSource func() cirun.StatusPolicy
	// KnownLimit bounds the decided results one upload response lists
	// (zero takes cirun.MaxKnownInResponse).
	KnownLimit int
	// GateUploadWait bounds how long a verdict request waits for the run's
	// uploads to be applied before it answers "still applying, ask again"
	// (zero takes DefaultGateUploadWait).
	GateUploadWait time.Duration
}

// DefaultGateUploadWait is how long a verdict request waits for the run's
// uploads: short enough that the answer fits the server's write timeout.
const DefaultGateUploadWait = 10 * time.Second

func (c Config) gateUploadWait() time.Duration {
	if c.GateUploadWait <= 0 {
		return DefaultGateUploadWait
	}
	return c.GateUploadWait
}

func (c Config) knownLimit() int {
	if c.KnownLimit <= 0 {
		return cirun.MaxKnownInResponse
	}
	return c.KnownLimit
}

func (c Config) caps() cirun.PipelineCaps {
	out := c.PipelineCaps
	if out.PerTenant <= 0 {
		out.PerTenant = cirun.DefaultMaxPipelinesPerTenant
	}
	if out.PerTrustConfig <= 0 {
		out.PerTrustConfig = cirun.DefaultMaxPipelinesPerTrustConfig
	}
	return out
}

// Service is the CI run service.
type Service struct {
	allowGate AllowRepositoryGate
	// builtinVerdicts tells whether an organization keeps the built-in mode
	// enforcing (SetBuiltinVerdicts).
	builtinVerdicts cirun.BuiltinVerdictReader
	orgs            tenantdom.AccessGate
	repo            cirun.Repository
	verifier        TokenVerifier
	assets          AssetStore
	branches        BranchStore
	baseline        BaselineReader
	ingester        ReportIngester
	units           BusinessUnits
	audit           Auditor
	alerts          AdminAlerter
	waits           *uploadWaits
	cfg             Config
	log             *logger.Logger
	now             func() time.Time
	purgeMu         sync.Mutex
	lastPurge       time.Time
	images          ImageLinker
	stepUp          shared.RecentAuthGate
	rules           SuppressionRules
	scope           ScopeLinker
	gitlab          GitLabClients
	identity        RepositoryIdentity
	secrets         SecretExposureRaiser
	// secretNotices tells people about the new secrets of a scan
	// (secret_notice.go).
	secretNotices RepositoryAlerter
	// origins tells whose changes a request brings (request_origin.go).
	origins  OriginChecker
	uploads  UploadQueue
	vex      VEXApplier
	kev      KEVChecker
	mappings MappingResolver
	// heads and ruleReader serve re-judging after a decision (rejudge.go).
	heads        HeadChecker
	ruleReader   SuppressionRuleReader
	rejudgeQueue *RejudgeQueue
	// checkInstalls tells a verdict whether the GitHub App check decides it.
	checkInstalls InstallationFinder

	renameMu   sync.Mutex
	renameSeen map[string]time.Time

	// unverified throttles the per-tenant record of refusals before
	// verification (refusal_reasons.go).
	unverified      unverifiedRecorder
	unverifiedStore cirun.UnverifiedRefusalStore
	// newRepos keeps the new repositories of all-projects trust
	// configurations (new_repositories.go).
	newRepos cirun.NewRepositoryStore
	// groupNotices throttles the new-group notices per configuration.
	groupNotices groupNotices

	// keyNotices throttles the pasted-key rotation notices.
	keyNotices noticeThrottle
}

// SetGitLab lets the gate read a GitLab merge request's target branch through
// the organization's GitLab connection, the only verified source of a GitLab
// merge request run's baseline (its token signs none). Without it such a run
// is compared with the default branch.
func (s *Service) SetGitLab(g GitLabClients) { s.gitlab = g }

// Deps are the service's collaborators.
type Deps struct {
	Repo     cirun.Repository
	Verifier TokenVerifier
	Assets   AssetStore
	Branches BranchStore
	Baseline BaselineReader
	Ingester ReportIngester
	Units    BusinessUnits
	Audit    Auditor
	// Alerts tells every administrator about break-glass (nil: audit only).
	Alerts AdminAlerter
}

// NewService creates the service.
func NewService(d Deps, cfg Config, log *logger.Logger) *Service {
	if log == nil {
		log = logger.NewNop()
	}
	return &Service{repo: d.Repo, verifier: d.Verifier, assets: d.Assets, branches: d.Branches, baseline: d.Baseline,
		ingester: d.Ingester, units: d.Units, audit: d.Audit, alerts: d.Alerts, waits: newUploadWaits(log), cfg: cfg, log: log.With("service", "cirun"), now: time.Now}
}

// SetClock replaces the clock (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// Actor is who performed an administrative action.
type Actor struct {
	UserID    string
	Email     string
	IP        string
	UserAgent string
	RequestID string
	// ScopeWrite and ScopeApprove: the caller holds
	// attack_surface:scope:write and attack_surface:scope:approve. A trust
	// adds repositories to scope only for a caller who may change scope, and
	// its entries follow the organization's approval rules as that caller.
	ScopeWrite   bool
	ScopeApprove bool
	// Owner: the caller is an owner of the organization.
	Owner bool
}

func (s *Service) logAudit(ctx context.Context, tenantID shared.ID, a Actor, ev auditapp.AuditEvent) {
	if s.audit == nil {
		return
	}
	if err := s.audit.LogEvent(ctx, auditapp.AuditContext{TenantID: tenantID.String(), ActorID: a.UserID,
		ActorEmail: a.Email, ActorIP: a.IP, UserAgent: a.UserAgent, RequestID: a.RequestID}, ev); err != nil {
		s.log.Warn("ci audit record not written", "action", ev.Action.String(), "error", logger.SanitizeError(err))
	}
}

func (s *Service) alertAdmins(ctx context.Context, tenantID shared.ID, a AdminAlert) {
	if s.alerts != nil {
		s.alerts.AlertAdmins(ctx, tenantID, a)
	}
}

// ---------------------------------------------------------------- exchange --

// ExchangeInput is a CI job's exchange request.
type ExchangeInput struct {
	TenantID string
	IDToken  string
	// RunID, when set, asks for a fresh token for a run this pipeline
	// already holds (a long job whose token expired). It is honored only for
	// the same repository, commit and pipeline run, before the run was
	// evaluated and within MaxRunContinuation of its start.
	RunID string
	// Aggregate asks to join the run shared by every job of the same
	// pipeline run (same pipeline, external run id, attempt and commit,
	// all from the verified token), opening it for the first job. Each
	// job gets its own upload token for it.
	Aggregate bool
	// Hints are what the job reports about itself, used only for what its
	// provider's token does not sign (cirun.Hints): the commit on CircleCI
	// (and Bitbucket or Jenkins tokens without one), the repository name on
	// Bitbucket.
	Hints     cirun.Hints
	ClientIP  string
	UserAgent string
}

// MaxRunContinuation bounds how long after its start a run can get a fresh
// token.
const MaxRunContinuation = 6 * time.Hour

// ExchangeOutput is a run and its upload token. The token is returned once
// and never stored.
type ExchangeOutput struct {
	Run       *cirun.Run
	Token     string
	ExpiresAt time.Time
	// JobID is the CI job the token was issued to (verified claim).
	JobID string
	// Joined: the job joined an aggregate run another job had opened.
	Joined bool
	// Exchanges is how many times the job's OIDC token has been exchanged,
	// this one included (more than 1: a re-exchange for the same run).
	Exchanges int
	// FailOnOutage tells the job to fail when the platform stops answering
	// (cirun.GatePolicy.FailsOnOutage of the run's repository).
	FailOnOutage bool
}

// Exchange verifies a CI job's OIDC token against the tenant's trust
// configurations and, when one admits it, creates a run on the repository
// asset and returns its upload token. Every refusal is ErrExchangeRefused.
func (s *Service) Exchange(ctx context.Context, in ExchangeInput) (*ExchangeOutput, error) {
	s.purgeReplay(ctx)
	tenantID, err := shared.IDFromString(strings.TrimSpace(in.TenantID))
	if err != nil || tenantID.IsZero() {
		return nil, s.refuseUnverified("tenant id is not a valid id")
	}
	issuer, err := oidc.UnverifiedIssuer(in.IDToken)
	if err != nil {
		return nil, s.refuseUnverified("token is malformed")
	}
	configs, err := s.repo.EnabledTrustConfigs(ctx, tenantID, strings.TrimRight(issuer, "/"))
	if err != nil {
		return nil, fmt.Errorf("load trust configurations: %w", err)
	}
	if len(configs) == 0 {
		// Before any verification: nothing is written to the tenant's audit
		// log, so an anonymous caller cannot fill it. The bounded,
		// deduplicated per-issuer record lets the administrator see that a
		// token named an issuer no configuration has.
		s.recordUnverified(ctx, tenantID, issuer, UnverifiedNoConfiguration, "")
		return nil, s.refuseUnverified("no enabled trust configuration for the issuer")
	}

	tok, claims, err := s.verify(ctx, in.IDToken, configs, in.Hints)
	if err != nil {
		s.log.Info("ci exchange refused: token did not verify", "tenant_id", tenantID.String(),
			"issuer", logger.SanitizeValue(issuer), "error", logger.SanitizeError(err))
		var unknown *pastedKeyUnknownError
		if errors.As(err, &unknown) {
			// The trust verifies with pasted keys only and the token names
			// another key: the provider rotated. Never a 503 (nothing would
			// change on retry); the administrators are told.
			s.notePastedKeyUnknown(ctx, tenantID, unknown.configs, oidc.UnverifiedKeyID(in.IDToken))
			return nil, &RefusedError{Code: RefuseUnknownKey, Message: UnknownKeyMessage}
		}
		if errors.Is(err, oidc.ErrJWKSUnavailable) || errors.Is(err, oidc.ErrKeyNotFound) {
			// The issuer's keys cannot be had right now (the issuer is
			// unreachable past the stale bound, or it rotated to a key the
			// platform may fetch only once per interval). Nothing was
			// claimed: the job may retry the same token shortly.
			cause := IssuerCause(err)
			s.recordUnverified(ctx, tenantID, issuer, UnverifiedKeysUnavailable, cause)
			// On a hosted issuer the caller may be anyone: the class stays
			// in the administrator's record.
			return nil, &IssuerUnavailableError{Cause: cause, Withheld: cirun.SharedIssuer(issuer)}
		}
		// The administrator's record names the class. A class decided after
		// the signature verified (audience, times, lifetime, claims) is told
		// to the job on a self-managed issuer, where only the issuer's own
		// jobs hold a signed token; on a hosted issuer anyone does, and the
		// job gets the generic refusal.
		cause := VerifyCause(err)
		s.recordRefused(ctx, tenantID, issuer, UnverifiedNotVerified, cause, tokenDetailOf(in.IDToken, configs[0].Provider))
		if VerifyCauseSigned(cause) && !cirun.SharedIssuer(issuer) {
			return nil, &RefusedError{Code: VerifyCauseCode(cause), Message: VerifyMessage(err, in.IDToken, tenantID, s.now())}
		}
		return nil, ErrExchangeRefused
	}

	cfg, refusals := admit(configs, tok, claims, s.now())
	if cfg == nil {
		s.auditRefusal(ctx, tenantID, in, claims, refusals)
		s.noteRenamedRepository(ctx, tenantID, issuer, claims, configs)
		// The token verified: on a self-managed issuer the job is told which
		// rule refused it and its own value that did not match, never the
		// configuration's values. On a hosted issuer anyone can mint a
		// verified token, and the rule kinds would map the organization's
		// trust rules: the job gets the generic refusal, and the
		// administrator sees the reason under CI/CD.
		if msg := RuleRefusalMessage(refusals, claims); msg != "" && !refusedOnSharedIssuer(refusals, configs) {
			return nil, &RefusedError{Code: "not_trusted", Message: msg, Reasons: refusalCodes(refusals)}
		}
		return nil, ErrExchangeRefused
	}
	// A suspended organization issues no run token. Checked once the
	// workload token verified, so only a trusted pipeline learns the status.
	if err := s.organizationOpen(ctx, tenantID); err != nil {
		return nil, err
	}
	// An all-projects configuration admits a repository an administrator
	// approved; a new one waits (checkNewRepository).
	if cfg.Rules.AllRepositories {
		if refusal, err := s.checkNewRepository(ctx, tenantID, cfg, claims); err != nil {
			return nil, err
		} else if refusal != nil {
			s.auditRefusal(ctx, tenantID, in, claims, []*cirun.Refusal{refusal})
			return nil, publicRefusal(refusal)
		}
	}
	// A repository name stays with the repository id that first reported
	// under it (checkRepositoryBinding).
	if refusal, err := s.checkRepositoryBinding(ctx, tenantID, cfg, claims); err != nil {
		return nil, err
	} else if refusal != nil {
		s.auditRefusal(ctx, tenantID, in, claims, []*cirun.Refusal{refusal})
		return nil, publicRefusal(refusal)
	}
	// The organization or namespace stays the one first admitted under its
	// name (checkOwnerPin).
	if refusal, err := s.checkOwnerPin(ctx, tenantID, cfg, claims); err != nil {
		return nil, err
	} else if refusal != nil {
		s.auditRefusal(ctx, tenantID, in, claims, []*cirun.Refusal{refusal})
		return nil, publicRefusal(refusal)
	}
	// The pipeline's identity comes from the verified claims only: a token
	// without an immutable repository id or a usable workflow path is not
	// admitted, whatever the trust configuration says.
	key, refusal := cirun.PipelineKeyFromClaims(cfg.Provider, cfg.Issuer, claims)
	if refusal != nil {
		s.auditRefusal(ctx, tenantID, in, claims, []*cirun.Refusal{refusal})
		return nil, publicRefusal(refusal)
	}
	legacy := claims.Audience != cfg.Audience
	if legacy {
		if refusal, err := s.checkLegacyAudience(ctx, tenantID, cfg, key); err != nil {
			return nil, err
		} else if refusal != nil {
			s.auditRefusal(ctx, tenantID, in, claims, []*cirun.Refusal{refusal})
			return nil, publicRefusal(refusal)
		}
	}
	vers := s.versions()
	if v := s.runnerVersion(in.UserAgent); runnerRefusal(v, vers) != nil {
		s.auditRefusal(ctx, tenantID, in, claims, []*cirun.Refusal{runnerRefusal(v, vers)})
		pin := vers.LatestVersion
		if pin == "" {
			pin = vers.MinVersion
		}
		return nil, &RunnerOutdatedError{Version: v, Min: vers.MinVersion, Pin: pin}
	}
	// The token's replay record: the first exchange claims it; the same
	// token presented again (an answer lost, a second step of the job) gets
	// a fresh upload token for the same run only (reexchange.go).
	digest := sha256.Sum256([]byte(in.IDToken))
	var runID *shared.ID
	if strings.TrimSpace(in.RunID) == "" && !in.Aggregate {
		// A plain run's id is chosen before it exists, so a re-exchange
		// after a failed creation makes this run and never a second one.
		id := shared.NewID()
		runID = &id
	}
	fresh, prior, err := s.repo.ClaimReplay(ctx, cirun.Replay{Issuer: tok.Issuer, JTI: tok.JTI, TenantID: &tenantID,
		TokenSHA256: digest[:], RunID: runID, ExpiresAt: tok.ExpiresAt.Add(time.Hour)})
	if err != nil {
		return nil, fmt.Errorf("record token id: %w", err)
	}
	exchanges := 1
	if !fresh {
		rp, err := s.reuseToken(ctx, tenantID, in, claims, tok, digest[:], prior)
		if err != nil {
			return nil, err
		}
		exchanges, runID = rp.Exchanges, rp.RunID
	}

	var out *ExchangeOutput
	switch {
	case !fresh && runID != nil:
		out, err = s.resumeRun(ctx, tenantID, cfg, claims, key, in, *runID, prior)
	case strings.TrimSpace(in.RunID) != "":
		out, err = s.continueRun(ctx, tenantID, cfg, claims, in.RunID, false)
		if errors.Is(err, ErrExchangeRefused) {
			s.auditRefusal(ctx, tenantID, in, claims, []*cirun.Refusal{{Code: "run_mismatch",
				Detail: "the token does not belong to the run it asked to continue"}})
			err = &RefusedError{Code: "run_mismatch", Message: "This CI token does not belong to the run it asked to continue."}
		}
	default:
		out, err = s.createRun(ctx, tenantID, cfg, claims, key, in.UserAgent, in.Aggregate, runID)
		err = s.refuseCreate(ctx, tenantID, in, claims, err)
	}
	if err == nil && (fresh || runID == nil || *runID != out.Run.ID) {
		if berr := s.repo.BindReplayRun(ctx, tok.Issuer, tok.JTI, tenantID, out.Run.ID); berr != nil {
			s.log.Warn("ci token run not recorded", "error", logger.SanitizeError(berr))
		}
	}
	if err == nil {
		out.Exchanges = exchanges
	}
	if err != nil {
		return nil, err
	}
	if err := s.repo.TouchTrustConfig(ctx, tenantID, cfg.ID, s.now(), tok.KeyID); err != nil {
		s.log.Warn("record trust config use failed", "trust_config_id", cfg.ID.String(), "error", logger.SanitizeError(err))
	}
	if !legacy && cfg.LegacyAudience != "" {
		// The pipeline uses the new audience: its legacy one is refused from
		// now on.
		if err := s.repo.MarkPipelineAudienceUpgraded(ctx, tenantID, key, s.now()); err != nil {
			s.log.Warn("ci pipeline audience upgrade not recorded", "error", logger.SanitizeError(err))
		}
	}
	s.auditIssued(ctx, tenantID, in, cfg, out, legacy)
	if !legacy {
		// A token whose audience names this organization is evidence that
		// one of its pipelines runs under the trust's scope; a legacy
		// audience proves nothing about this organization.
		s.scopeSeen(ctx, tenantID, cfg, claims, out)
	}
	return s.withOutageSetting(ctx, out), nil
}

// withOutageSetting adds what the gate policy of the run's repository says
// about an outage.
func (s *Service) withOutageSetting(ctx context.Context, out *ExchangeOutput) *ExchangeOutput {
	policy, _, err := s.ResolvePolicy(ctx, out.Run.TenantID, out.Run.RepositoryAssetID)
	if err != nil {
		// The run exists: the job goes on as if the setting were off.
		s.log.Warn("ci exchange: gate policy not read, the job passes on an outage", "run_id", out.Run.ID.String(),
			"error", logger.SanitizeError(err))
		return out
	}
	out.FailOnOutage = policy.FailsOnOutage()
	return out
}

// RefuseRepositoryBinding refuses a job whose repository name is already
// bound to another repository id of the same CI issuer in the tenant.
const RefuseRepositoryBinding = "repository_binding"

// bindsRepositoryID reports whether a provider's pipeline key is the
// repository's own immutable id (GitHub repository_id, GitLab project_id,
// Bitbucket repositoryUuid), so a repository name can be bound to it. The
// other providers key pipelines on a CI project or job, which may build
// several repositories.
func bindsRepositoryID(p cirun.Provider) bool {
	return p == cirun.ProviderGitHub || p == cirun.ProviderGitLab || p == cirun.ProviderBitbucket
}

// checkRepositoryBinding keeps a repository asset with the repository that
// first reported into it. Trust rules match owners and repositories by
// name; a name can change hands (an organization renamed or deleted and its
// name registered again, a repository deleted and created anew, and on
// Bitbucket a name the token does not sign at all). The first repository id
// that reports under a name keeps it while that pipeline is not retired:
// a different repository under the same name is refused (audited) until an
// administrator retires the old pipeline.
func (s *Service) checkRepositoryBinding(ctx context.Context, tenantID shared.ID, cfg *cirun.TrustConfig, c cirun.Claims) (*cirun.Refusal, error) {
	if !bindsRepositoryID(cfg.Provider) || strings.TrimSpace(c.RepositoryID) == "" {
		return nil, nil
	}
	name := asset.NormalizeName(c.CanonicalRepository(), asset.AssetTypeRepository, "")
	names := []string{name, c.RepositoryKey("").Name(), cirun.NameWithoutPort(name)}
	slices.Sort(names)
	for _, name := range slices.Compact(names) {
		bound, err := s.repo.RepositoryBoundElsewhere(ctx, tenantID, cfg.Provider, cfg.Issuer, name, c.RepositoryID)
		if err != nil {
			return nil, fmt.Errorf("check repository binding: %w", err)
		}
		if bound {
			return &cirun.Refusal{Code: RefuseRepositoryBinding,
				Detail: fmt.Sprintf("repository %q reports under another repository id", name)}, nil
		}
	}
	return nil, nil
}

// RefuseOwnerPin refuses a job whose organization or namespace name is
// pinned to another immutable id.
const RefuseOwnerPin = "owner_id_mismatch"

// checkOwnerPin keeps a trust configuration with the organization (GitHub
// repository_owner_id) or namespace (GitLab namespace_id) that first used a
// name. Rules match names, and an organization renamed or deleted gives its
// name to whoever registers it next; the first admitted exchange pins the id
// (audited) and a later token with the same name and another id is refused.
// An administrator re-pins by changing the configuration's owners or
// repositories, which drops its pins.
func (s *Service) checkOwnerPin(ctx context.Context, tenantID shared.ID, cfg *cirun.TrustConfig, c cirun.Claims) (*cirun.Refusal, error) {
	if cfg.Provider != cirun.ProviderGitHub && cfg.Provider != cirun.ProviderGitLab {
		return nil, nil
	}
	name, id := strings.TrimSpace(c.OwnerName), strings.TrimSpace(c.OwnerID)
	if name == "" || id == "" || len(name) > 500 || len(id) > 64 {
		return nil, nil
	}
	pinned, created, err := s.repo.PinOwner(ctx, tenantID, cfg.ID, name, id)
	if err != nil {
		return nil, fmt.Errorf("pin CI owner: %w", err)
	}
	if created {
		s.logAudit(ctx, tenantID, Actor{Email: ciActor(c)},
			auditapp.NewSuccessEvent(auditdom.ActionCITrustConfigUpdated, auditdom.ResourceTypeCITrustConfig, cfg.ID.String()).
				WithResourceName(cfg.Name).
				WithMessage(fmt.Sprintf("CI trust configuration %q pinned %s to id %s", cfg.Name, name, id)).
				WithMetadata("owner_pinned", name).
				WithMetadata("owner_id", id))
		return nil, nil
	}
	if pinned != id {
		return &cirun.Refusal{Code: RefuseOwnerPin,
			Detail: fmt.Sprintf("%s is pinned to id %s; the token names id %s", name, pinned, id)}, nil
	}
	return nil, nil
}

// verify tries the token against each distinct provider and audience of
// the configurations; the first that verifies wins. The claims are read with
// that provider's mapping and completed with the job's hints where the
// provider signs nothing (cirun.Claims.ApplyHints).
func (s *Service) verify(ctx context.Context, raw string, configs []cirun.TrustConfig, hints cirun.Hints) (*oidc.WorkloadToken, cirun.Claims, error) {
	return s.verifyWith(ctx, raw, configs, hints, false)
}

// verifyWith is verify; with cachedOnly it makes no network request.
func (s *Service) verifyWith(ctx context.Context, raw string, configs []cirun.TrustConfig, hints cirun.Hints,
	cachedOnly bool) (*oidc.WorkloadToken, cirun.Claims, error) {
	if s.verifier == nil {
		return nil, cirun.Claims{}, errors.New("no token verifier")
	}
	tried := map[string]bool{}
	var lastErr, fetchErr error
	var unknownKey []cirun.TrustConfig
	now := s.now()
	for _, c := range configs {
		keys, err := c.PastedKeys()
		if err != nil {
			// Stored keys that no longer parse refuse the token (fail
			// closed); they were valid when saved.
			s.log.Warn("ci trust configuration has unusable pasted signing keys", "trust_config_id", c.ID.String(),
				"error", logger.SanitizeError(err))
			lastErr = err
			continue
		}
		// A configuration with pasted keys is verified on its own: two
		// configurations of one issuer may hold different keys.
		scope := ""
		if keys != nil {
			scope = c.ID.String()
		}
		auds := []string{c.Audience}
		if c.LegacyAccepted(c.LegacyAudience, now) {
			// The audience the configuration had before audiences named the
			// tenant: admitted only for a pipeline not yet moved to the new
			// one (checked in Exchange once the pipeline is known).
			auds = append(auds, c.LegacyAudience)
		}
		for _, aud := range auds {
			key := string(c.Provider) + "\x00" + aud + "\x00" + scope
			if tried[key] {
				continue
			}
			tried[key] = true
			tok, err := s.verifier.VerifyWorkloadToken(ctx, raw, oidc.WorkloadExpectations{Issuer: c.Issuer, Audience: aud,
				NormalizeAudience: cirun.NormalizeAudience,
				JTIOptional:       cirun.JTIOptional(c.Provider), Keys: keys, CachedOnly: cachedOnly})
			if err != nil {
				lastErr = err
				switch {
				case errors.Is(err, oidc.ErrPastedKeyUnknown):
					unknownKey = append(unknownKey, c)
				case errors.Is(err, oidc.ErrJWKSUnavailable) || errors.Is(err, oidc.ErrKeyNotFound):
					fetchErr = err
				}
				continue
			}
			// Downstream (admit, the replay record, the run) keys on the
			// configuration's spelling of the issuer.
			tok.Issuer = c.Issuer
			claims := cirun.ParseClaims(c.Provider, tok.Claims)
			// The replay key the verifier chose (the token's jti, or a hash of
			// the token for a provider that sends none).
			claims.JTI = tok.JTI
			claims.ApplyHints(hints)
			claims.Audience = aud
			return tok, claims, nil
		}
	}
	switch {
	case fetchErr != nil:
		// A configuration that fetches could not get the keys: the job
		// may retry (it may verify once the keys are back).
		return nil, cirun.Claims{}, fetchErr
	case len(unknownKey) > 0:
		return nil, cirun.Claims{}, &pastedKeyUnknownError{configs: unknownKey}
	case lastErr == nil:
		lastErr = errors.New("no audience to verify against")
	}
	return nil, cirun.Claims{}, lastErr
}

// admit returns the first configuration (with the token's audience) whose
// rules admit the claims, or the refusals of each.
func admit(configs []cirun.TrustConfig, tok *oidc.WorkloadToken, claims cirun.Claims, now time.Time) (*cirun.TrustConfig, []*cirun.Refusal) {
	var refusals []*cirun.Refusal
	for i := range configs {
		c := &configs[i]
		if (c.Audience != claims.Audience && !c.LegacyAccepted(claims.Audience, now)) ||
			c.Issuer != tok.Issuer || c.Provider != claims.Provider {
			continue
		}
		if r := c.Rules.Admit(claims); r != nil {
			r.ConfigID, r.ConfigName = c.ID, c.Name
			refusals = append(refusals, r)
			continue
		}
		return c, nil
	}
	return nil, refusals
}

func (s *Service) createRun(ctx context.Context, tenantID shared.ID, cfg *cirun.TrustConfig, c cirun.Claims,
	key cirun.PipelineKey, userAgent string, aggregate bool, runID *shared.ID) (*ExchangeOutput, error) {
	if aggregate && strings.TrimSpace(c.RunID) == "" {
		return nil, errAggregateNoRunID
	}
	repoName := c.CanonicalRepository()
	repoAsset, err := s.resolveRepositoryAsset(ctx, tenantID, c, key, repoName)
	if err != nil {
		return nil, err
	}
	defaultBranch := s.runDefaultBranch(ctx, tenantID, cfg, repoAsset.ID(), repoAsset.Name(), protectedPush(c))
	s.recordProtectedClaim(ctx, tenantID, cfg, repoAsset.ID(), repoAsset.Name(), defaultBranch, c)
	now := s.now().UTC()
	cfgID := cfg.ID
	templateRef, templateSHA := cirun.Template(cfg.Provider, cfg.Issuer, c)
	pipeline, err := s.upsertPipeline(ctx, &cirun.Pipeline{
		ID: shared.NewID(), TenantID: tenantID, Provider: key.Provider, Issuer: key.Issuer,
		ExternalRepoID: key.ExternalRepoID, WorkflowPath: key.WorkflowPath, RepositoryAssetID: repoAsset.ID(),
		TrustConfigID: &cfgID, RepositoryName: repoAsset.Name(),
		WorkflowName: cirun.SanitizeLabel(c.WorkflowName, 255),
		TemplateRef:  templateRef, TemplateSHA: templateSHA, DefaultBranch: defaultBranch, CreatedAt: now,
	}, c.IsForkEvent(), cfg)
	if err != nil {
		return nil, err
	}
	recent, err := s.repo.CountPipelineRunsSince(ctx, tenantID, pipeline.ID, now.Add(-time.Hour))
	if err != nil {
		return nil, fmt.Errorf("count pipeline runs: %w", err)
	}
	if limit := cfg.RunsPerHourCap(); recent >= limit {
		return nil, &pipelineRateError{cap: limit}
	}
	sensorVersion := s.runnerVersion(userAgent)
	token, hash, err := cirun.NewToken()
	if err != nil {
		return nil, err
	}
	expires := now.Add(cirun.TokenTTL)
	id := shared.NewID()
	if runID != nil && !aggregate {
		id = *runID
	}
	run := &cirun.Run{
		ID:                id,
		TenantID:          tenantID,
		TrustConfigID:     &cfgID,
		RepositoryAssetID: repoAsset.ID(),
		Provider:          cfg.Provider,
		Issuer:            cfg.Issuer,
		Repository:        repoAsset.Name(),
		Ref:               truncate(c.Ref, 500),
		Branch:            truncate(c.Branch, 255),
		CommitSHA:         truncate(c.SHA, 64),
		CommitVerified:    c.CommitVerified,
		BaseRef:           truncate(CleanBaseRef(c), 255),
		Visibility:        c.Visibility,
		PullRequest:       truncate(c.PullRequest, 32),
		DefaultBranch:     defaultBranch,
		IsDefaultBranch:   cirun.IsDefaultBranchRun(c, defaultBranch),
		Event:             truncate(c.Event, 64),
		Environment:       truncate(c.Environment, 255),
		Actor:             truncate(c.Actor, 255),
		ExternalRunID:     truncate(c.RunID, 64),
		RunAttempt:        truncate(c.RunAttempt, 16),
		ExternalJobID:     truncate(c.JobID, 64),
		Workflow:          truncate(c.Workflow, 500),
		PipelineURL:       truncate(cirun.PipelineURL(cfg.Provider, cfg.Issuer, c), 1000),
		Fork:              c.IsForkEvent(),
		TokenHash:         hash,
		TokenExpiresAt:    &expires,
		Status:            cirun.StatusRunning,
		PipelineID:        &pipeline.ID,
		SensorVersion:     sensorVersion,
		TemplateRef:       templateRef,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if aggregate {
		return s.joinAggregate(ctx, run, token, hash, expires)
	}
	if err := s.repo.CreateRun(ctx, run); err != nil {
		return nil, fmt.Errorf("create run: %w", err)
	}
	s.refreshPipeline(ctx, tenantID, run.PipelineID)
	return &ExchangeOutput{Run: run, Token: token, ExpiresAt: expires, JobID: run.ExternalJobID}, nil
}

// joinAggregate opens or joins the aggregate run of the pipeline run that
// run describes and issues this job its own upload token for it. The run is
// found by its pipeline, external run id, attempt and commit, all taken
// from the verified token, so a job can only join a run of its own
// pipeline run; another job's token keeps working.
func (s *Service) joinAggregate(ctx context.Context, run *cirun.Run, token string, hash []byte, expires time.Time) (*ExchangeOutput, error) {
	jobID := run.ExternalJobID
	run.Aggregate, run.ExternalJobID, run.TokenHash, run.TokenExpiresAt = true, "", nil, nil
	open, created, err := s.repo.OpenAggregateRun(ctx, run)
	if errors.Is(err, cirun.ErrRunNotFound) {
		// The open run was evaluated between the insert and the read: one
		// more attempt opens the next one.
		open, created, err = s.repo.OpenAggregateRun(ctx, run)
	}
	if err != nil {
		return nil, fmt.Errorf("open aggregate run: %w", err)
	}
	if open.Repository != run.Repository || open.Issuer != run.Issuer || open.RepositoryAssetID != run.RepositoryAssetID {
		return nil, ErrExchangeRefused
	}
	if err := s.repo.AddRunToken(ctx, open.TenantID, open.ID, hash, jobID, expires); err != nil {
		return nil, fmt.Errorf("add run token: %w", err)
	}
	if created {
		s.refreshPipeline(ctx, open.TenantID, open.PipelineID)
	}
	return &ExchangeOutput{Run: open, Token: token, ExpiresAt: expires, JobID: jobID, Joined: !created}, nil
}

// runnerVersion is the sensor version the runner's User-Agent reports
// (normalized; "" when it reports none).
// runnerRefusal refuses a runner below the minimum CI runner release. The
// version is the one the runner reports (User-Agent): this keeps known-bad
// releases out, it does not authenticate the binary. A client that reports
// no version is admitted and shown as unknown.
// versions is the CI runner release line in effect now (Config.VersionSource,
// else Config.Versions).
func (s *Service) versions() cirun.StatusPolicy {
	if s.cfg.VersionSource != nil {
		return s.cfg.VersionSource()
	}
	return s.cfg.Versions
}

func runnerRefusal(version string, pol cirun.StatusPolicy) *cirun.Refusal {
	if pol.MinVersion == "" || sensor.ClassifyVersion(version, "", pol.MinVersion) != sensor.VersionUnsupported {
		return nil
	}
	return &cirun.Refusal{Code: "runner_outdated",
		Detail: fmt.Sprintf("CI runner %s is older than the minimum supported CI runner release %s", version, pol.MinVersion)}
}

func (s *Service) runnerVersion(userAgent string) string {
	_, v := sensor.ResolveBuild(sensor.BuildReport{}, "", userAgent, s.now())
	return sensor.NormalizeVersion(v)
}

// upsertPipeline finds or creates the run's pipeline within the caps and
// audits a new one. Only an admitted, verified exchange gets here.
func (s *Service) upsertPipeline(ctx context.Context, p *cirun.Pipeline, fork bool, cfg *cirun.TrustConfig) (*cirun.Pipeline, error) {
	out, created, err := s.repo.UpsertPipeline(ctx, p, fork, s.cfg.caps())
	if err != nil {
		if errors.Is(err, cirun.ErrPipelineCap) {
			return nil, err
		}
		return nil, fmt.Errorf("upsert pipeline: %w", err)
	}
	if created {
		s.logAudit(ctx, p.TenantID, Actor{Email: "ci:" + string(p.Provider)},
			auditapp.NewSuccessEvent(auditdom.ActionCIPipelineCreated, auditdom.ResourceTypeCIPipeline, out.ID.String()).
				WithResourceName(out.RepositoryName+" "+out.WorkflowPath).
				WithMessage(fmt.Sprintf("CI pipeline %s on %s registered by %q", out.WorkflowPath, out.RepositoryName, cfg.Name)).
				WithMetadata("trust_config_id", cfg.ID.String()).
				WithMetadata("provider", string(out.Provider)).
				WithMetadata("external_repo_id", out.ExternalRepoID).
				WithMetadata("workflow_path", out.WorkflowPath).
				WithMetadata("repository_asset_id", out.RepositoryAssetID.String()).
				WithMetadata("fork", fork))
	}
	return out, nil
}

// refreshPipeline recomputes a pipeline's run summary. A failure is logged:
// the next run refreshes it again, and the run itself is recorded.
func (s *Service) refreshPipeline(ctx context.Context, tenantID shared.ID, pipelineID *shared.ID) {
	if pipelineID == nil {
		return
	}
	if err := s.repo.RefreshPipeline(ctx, tenantID, *pipelineID); err != nil {
		s.log.Warn("ci pipeline summary not refreshed", "pipeline_id", pipelineID.String(), "error", logger.SanitizeError(err))
	}
}

// continueRun issues a fresh token for an existing run of the same job: same
// tenant, repository, commit, CI run id and attempt, and the same job when
// the run recorded one; not yet evaluated and recent. Anything else is
// ErrExchangeRefused: another job of the pipeline, or a re-run, gets its own
// run.
func (s *Service) continueRun(ctx context.Context, tenantID shared.ID, cfg *cirun.TrustConfig, c cirun.Claims, rawRunID string, keepTokens bool) (*ExchangeOutput, error) {
	runID, err := shared.IDFromString(strings.TrimSpace(rawRunID))
	if err != nil {
		return nil, ErrExchangeRefused
	}
	run, err := s.repo.GetRun(ctx, tenantID, runID)
	if err != nil {
		if errors.Is(err, shared.ErrNotFound) {
			return nil, ErrExchangeRefused
		}
		return nil, fmt.Errorf("load run: %w", err)
	}
	now := s.now().UTC()
	if !namesRepository(run.Repository, c) ||
		run.CommitSHA != c.SHA || run.ExternalRunID == "" || run.ExternalRunID != c.RunID || run.Issuer != cfg.Issuer ||
		run.RunAttempt != truncate(c.RunAttempt, 16) || (run.ExternalJobID != "" && run.ExternalJobID != truncate(c.JobID, 64)) ||
		run.Status != cirun.StatusRunning || now.Sub(run.CreatedAt) > MaxRunContinuation {
		return nil, ErrExchangeRefused
	}
	token, hash, err := cirun.NewToken()
	if err != nil {
		return nil, err
	}
	expires := now.Add(cirun.TokenTTL)
	if run.Aggregate || keepTokens {
		// Another job's token of the run (or, on a re-exchange, the token
		// the same job already holds) must keep working: add a token
		// instead of rotating one.
		if err := s.repo.AddRunToken(ctx, tenantID, run.ID, hash, truncate(c.JobID, 64), expires); err != nil {
			return nil, fmt.Errorf("add run token: %w", err)
		}
		return &ExchangeOutput{Run: run, Token: token, ExpiresAt: expires, JobID: truncate(c.JobID, 64)}, nil
	}
	if err := s.repo.RotateRunToken(ctx, tenantID, run.ID, hash, expires); err != nil {
		return nil, fmt.Errorf("rotate run token: %w", err)
	}
	run.TokenHash, run.TokenExpiresAt = hash, &expires
	return &ExchangeOutput{Run: run, Token: token, ExpiresAt: expires, JobID: run.ExternalJobID}, nil
}

// repositoryAsset finds the tenant's repository asset by its canonical name
// or creates it. The trust configuration admitted the repository, which is
// what entitles the run to add it to the inventory.
// RepositoryIdentity finds a repository asset by the code host's immutable
// repository id (postgres.RepositoryIdentityRepository).
type RepositoryIdentity interface {
	RepositoryCandidates(ctx context.Context, tenantID shared.ID, repoIDs, names []string) ([]asset.RepositoryCandidate, error)
	RepositoryCandidatesAnyPort(ctx context.Context, tenantID shared.ID, host, path string) ([]asset.RepositoryCandidate, error)
	StampRepositoryIdentity(ctx context.Context, tenantID, assetID shared.ID, host, path, repoID string) error
	RenameRepositoryAsset(ctx context.Context, tenantID, assetID shared.ID, name string) (bool, error)
	RepositoryAssetOfPipelineRepo(ctx context.Context, tenantID shared.ID, provider, issuer, externalRepoID string) (shared.ID, bool, error)
	RepositoryAssetOfPipeline(ctx context.Context, tenantID shared.ID, key cirun.PipelineKey) (shared.ID, bool, error)
}

// SetRepositoryIdentity makes the exchange find a repository asset by the
// code host's repository id before its name, so a renamed or transferred
// repository keeps its asset (findings, branches, policy, expectations) and
// repository import and CI share one asset. Without it the asset is found by
// name only.
func (s *Service) SetRepositoryIdentity(r RepositoryIdentity) { s.identity = r }

// providerRepositoryID is the code host's immutable id of the job's
// repository, for the providers whose token signs one: the GitHub
// repository id, the GitLab project id, the Bitbucket repository UUID.
func providerRepositoryID(c cirun.Claims) string {
	switch c.Provider {
	case cirun.ProviderGitHub, cirun.ProviderGitLab, cirun.ProviderBitbucket:
		return c.RepositoryID
	}
	return ""
}

// namesRepository reports whether a stored repository name is that of the
// job's repository. An older name may leave out the port of the server, and a
// checkout address may have another one.
func namesRepository(stored string, c cirun.Claims) bool {
	k := c.RepositoryKey("")
	return stored == asset.NormalizeName(c.CanonicalRepository(), asset.AssetTypeRepository, "") || k.KeepsName(stored) ||
		(c.RepositoryAddress != "" && k.AtHost(stored))
}

// resolveRepositoryAsset finds the job's repository asset by identity, in
// order: the asset of an existing pipeline of the same provider repository
// id (a renamed repository keeps its asset), or of this pipeline when its
// token signs no id; the asset with that id on the
// same server (repository import, an added repository); the asset with the same
// path there; else a new one named host/path, with the port when another one
// has that name. An asset found under another path is renamed when the name is
// free; a name that only leaves out the port stays. The id is recorded on
// the asset so repository import finds it too.
func (s *Service) resolveRepositoryAsset(ctx context.Context, tenantID shared.ID, c cirun.Claims, key cirun.PipelineKey, name string) (*asset.Asset, error) {
	repoID := providerRepositoryID(c)
	norm := asset.NormalizeName(name, asset.AssetTypeRepository, "")
	if s.identity == nil || !strings.Contains(norm, "/") {
		return s.repositoryAsset(ctx, tenantID, name)
	}
	repo := c.RepositoryKey(repoID)
	norm = cirun.NameWithoutPort(norm)
	var id shared.ID
	var found bool
	var err error
	if repoID != "" {
		id, found, err = s.identity.RepositoryAssetOfPipelineRepo(ctx, tenantID, string(key.Provider), key.Issuer, key.ExternalRepoID)
	} else {
		id, found, err = s.pipelineRepository(ctx, tenantID, key, repo)
	}
	if err == nil && !found {
		var newName string
		if id, found, newName, err = s.storedRepository(ctx, tenantID, c, repo); newName != "" {
			norm = newName
		}
	}
	if err != nil {
		return nil, err
	}
	var a *asset.Asset
	if found {
		if a, err = s.assets.GetByID(ctx, tenantID, id); err != nil && !errors.Is(err, shared.ErrNotFound) {
			return nil, fmt.Errorf("load repository asset: %w", err)
		}
	}
	if a == nil || a.Type() != asset.AssetTypeRepository {
		if a, err = s.repositoryAsset(ctx, tenantID, norm); err != nil {
			return nil, err
		}
	} else if a.Name() != norm && !namesRepository(a.Name(), c) {
		renamed, err := s.identity.RenameRepositoryAsset(ctx, tenantID, a.ID(), norm)
		if err == nil && !renamed && repo.Server.Port != "" {
			norm = repo.Name() // the name without the port is taken
			renamed, err = s.identity.RenameRepositoryAsset(ctx, tenantID, a.ID(), norm)
		}
		if err != nil {
			return nil, err
		}
		if renamed {
			s.logAudit(ctx, tenantID, Actor{Email: ciActor(c)}, repositoryRenamedEvent(a.ID(), a.Name(), norm, c, key))
			if fresh, err := s.assets.GetByID(ctx, tenantID, a.ID()); err == nil && fresh != nil {
				a = fresh
			}
		} else {
			s.log.Info("ci exchange: repository asset keeps its name (the new name is taken)", "asset_id", a.ID().String())
		}
	}
	if err := s.identity.StampRepositoryIdentity(ctx, tenantID, a.ID(), repo.Server.String(), repo.Path, repoID); err != nil {
		return nil, err
	}
	return a, nil
}

// pipelineRepository keeps a pipeline whose token signs no repository id on
// the asset it reports to, while that is still the same path on the same host:
// its findings stay together also when the job reaches the server by a port
// of its own.
func (s *Service) pipelineRepository(ctx context.Context, tenantID shared.ID, key cirun.PipelineKey, k cirun.RepositoryKey) (shared.ID, bool, error) {
	id, found, err := s.identity.RepositoryAssetOfPipeline(ctx, tenantID, key)
	if err != nil || !found {
		return shared.ID{}, false, err
	}
	a, err := s.assets.GetByID(ctx, tenantID, id)
	if errors.Is(err, shared.ErrNotFound) {
		return shared.ID{}, false, nil
	}
	if err != nil {
		return shared.ID{}, false, fmt.Errorf("load repository asset: %w", err)
	}
	return id, a != nil && k.AtHost(a.Name()), nil
}

// storedRepository finds the stored repository a job reports for, or says how
// to name a new one. A row that
// does not say which server it is on is not taken: a report must not land on
// a guess. A job that knows the repository by its checkout address only takes
// the one row of that path on the host, whatever its port.
func (s *Service) storedRepository(ctx context.Context, tenantID shared.ID, c cirun.Claims, k cirun.RepositoryKey) (id shared.ID, found bool, newName string, err error) {
	if c.RepositoryAddress != "" {
		stored, err := s.identity.RepositoryCandidatesAnyPort(ctx, tenantID, k.Server.Host, k.Path)
		if err != nil {
			return shared.ID{}, false, "", err
		}
		if m := k.MatchCheckout(stored); m != nil {
			return m.AssetID, true, "", nil
		}
		return shared.ID{}, false, k.NewName(stored), nil
	}
	stored, err := s.identity.RepositoryCandidates(ctx, tenantID, k.IDs(), k.Names())
	if err != nil {
		return shared.ID{}, false, "", err
	}
	newName = k.NewName(stored)
	stored = slices.DeleteFunc(stored, func(c asset.RepositoryCandidate) bool { return !k.NamesServer(c) })
	if c, same := k.Match(stored); c != nil && same {
		return c.AssetID, true, "", nil
	}
	return shared.ID{}, false, newName, nil
}

// repositoryRenamedEvent records that a CI run renamed the repository asset
// it found by the code host's repository id.
func repositoryRenamedEvent(assetID shared.ID, oldName, newName string, c cirun.Claims, key cirun.PipelineKey) auditapp.AuditEvent {
	return auditapp.NewSuccessEvent(auditdom.ActionAssetRenamed, auditdom.ResourceTypeAsset, assetID.String()).
		WithResourceName(newName).
		WithMessage(fmt.Sprintf("Repository asset renamed from %s to %s (same %s repository id)", oldName, newName, c.Provider)).
		WithMetadata("old_name", oldName).
		WithMetadata("new_name", newName).
		WithMetadata("provider", string(c.Provider)).
		WithMetadata("issuer", key.Issuer).
		WithMetadata("repository_id", key.ExternalRepoID).
		WithMetadata("source", "ci")
}

func (s *Service) repositoryAsset(ctx context.Context, tenantID shared.ID, name string) (*asset.Asset, error) {
	norm := asset.NormalizeName(name, asset.AssetTypeRepository, "")
	a, err := s.assets.GetByName(ctx, tenantID, norm)
	if err == nil && a != nil {
		if a.Type() != asset.AssetTypeRepository {
			return nil, fmt.Errorf("%w: asset %q is not a repository", shared.ErrConflict, norm)
		}
		return a, nil
	}
	if err != nil && !errors.Is(err, shared.ErrNotFound) {
		return nil, fmt.Errorf("find repository asset: %w", err)
	}
	created, err := asset.NewAssetWithTenant(tenantID, norm, asset.AssetTypeRepository, asset.CriticalityMedium)
	if err != nil {
		return nil, fmt.Errorf("new repository asset: %w", err)
	}
	if err := s.assets.Create(ctx, created); err != nil {
		// Another exchange created it first.
		if again, gerr := s.assets.GetByName(ctx, tenantID, norm); gerr == nil && again != nil {
			return again, nil
		}
		return nil, fmt.Errorf("create repository asset: %w", err)
	}
	return created, nil
}

func (s *Service) refuseUnverified(reason string) error {
	s.log.Info("ci exchange refused", "reason", reason)
	return ErrExchangeRefused
}

func (s *Service) auditRefusal(ctx context.Context, tenantID shared.ID, in ExchangeInput, c cirun.Claims, refusals []*cirun.Refusal) {
	codes := make([]string, 0, len(refusals))
	details := make([]string, 0, len(refusals))
	for _, r := range refusals {
		codes = append(codes, r.Code)
		details = append(details, r.Detail)
	}
	if len(codes) == 0 {
		codes = append(codes, "no_matching_configuration")
	}
	ev := auditapp.NewDeniedEvent(auditdom.ActionCIRunTokenRefused, auditdom.ResourceTypeCIRun, "",
		strings.Join(codes, ",")).
		WithResourceName(c.Repository).
		WithMessage(fmt.Sprintf("CI token from %s refused: %s", nonEmpty(c.Repository, "an unknown repository"), strings.Join(details, "; "))).
		WithMetadata("reasons", codes).
		WithMetadata("provider", string(c.Provider)).
		WithMetadata("repository", c.Repository).
		WithMetadata("ref", c.Ref).
		WithMetadata("event", c.Event).
		WithMetadata("actor", c.Actor).
		WithMetadata("pipeline_run_id", c.RunID).
		WithMetadata("run_attempt", c.RunAttempt).
		WithMetadata("job_id", c.JobID).
		WithMetadata("commit_sha", c.SHA).
		WithMetadata("commit_verified", c.CommitVerified).
		WithMetadata("issuer", c.Issuer).
		WithMetadata("owner", c.Owner()).
		WithMetadata("environment", c.Environment).
		WithMetadata("workflow_definition", c.WorkflowDefinition()).
		WithMetadata("configs", refusalConfigs(refusals)).
		WithMetadata("claims", cirun.NewRefusedClaims(c).Map())
	for _, code := range codes {
		if code == "replay" {
			ev = ev.WithSeverity(auditdom.SeverityHigh)
		}
	}
	s.logAudit(ctx, tenantID, Actor{Email: ciActor(c), IP: in.ClientIP, UserAgent: in.UserAgent}, ev)
}

// checkLegacyAudience admits a token with the configuration's legacy
// audience only for a pipeline that existed before audiences named the
// tenant and has not exchanged a token with the new audience since.
func (s *Service) checkLegacyAudience(ctx context.Context, tenantID shared.ID, cfg *cirun.TrustConfig, key cirun.PipelineKey) (*cirun.Refusal, error) {
	exists, upgraded, err := s.repo.PipelineAudienceState(ctx, tenantID, key)
	if err != nil {
		return nil, fmt.Errorf("load pipeline audience: %w", err)
	}
	if exists && !upgraded {
		return nil, nil
	}
	return &cirun.Refusal{Code: "legacy_audience", Detail: fmt.Sprintf(
		"the token's audience is the configuration's old one; this pipeline must request %s", cfg.Audience)}, nil
}

func (s *Service) auditIssued(ctx context.Context, tenantID shared.ID, in ExchangeInput, cfg *cirun.TrustConfig, out *ExchangeOutput, legacy bool) {
	r := out.Run
	ev := auditapp.NewSuccessEvent(auditdom.ActionCIRunTokenIssued, auditdom.ResourceTypeCIRun, r.ID.String()).
		WithResourceName(r.Repository).
		WithMessage(fmt.Sprintf("CI run on %s (%s) admitted by %q", r.Repository, nonEmpty(r.Branch, r.Ref), cfg.Name)).
		WithMetadata("trust_config_id", cfg.ID.String()).
		WithMetadata("trust_config", cfg.Name).
		WithMetadata("legacy_audience", legacy).
		WithMetadata("repository", r.Repository).
		WithMetadata("repository_asset_id", r.RepositoryAssetID.String()).
		WithMetadata("ref", r.Ref).
		WithMetadata("commit_sha", r.CommitSHA).
		WithMetadata("commit_verified", r.CommitVerified).
		WithMetadata("event", r.Event).
		WithMetadata("actor", r.Actor).
		WithMetadata("pipeline_run_id", r.ExternalRunID).
		WithMetadata("run_attempt", r.RunAttempt).
		WithMetadata("job_id", out.JobID).
		WithMetadata("continuation", strings.TrimSpace(in.RunID) != "").
		WithMetadata("token_exchanges", out.Exchanges).
		WithMetadata("aggregate", r.Aggregate).
		WithMetadata("joined", out.Joined).
		WithMetadata("pipeline_url", r.PipelineURL).
		WithMetadata("fork", r.Fork).
		WithMetadata("token_expires_at", out.ExpiresAt.Format(time.RFC3339))
	s.logAudit(ctx, tenantID, Actor{Email: ciActor(cirun.Claims{Provider: r.Provider, Actor: r.Actor}), IP: in.ClientIP,
		UserAgent: in.UserAgent}, ev)
}

// ciActor names the CI identity in the audit actor field.
func ciActor(c cirun.Claims) string {
	if c.Actor == "" {
		return "ci:" + string(c.Provider)
	}
	return "ci:" + string(c.Provider) + ":" + c.Actor
}

// purgeReplay drops expired token ids at most every ten minutes.
func (s *Service) purgeReplay(ctx context.Context) {
	s.purgeMu.Lock()
	if s.now().Sub(s.lastPurge) < 10*time.Minute {
		s.purgeMu.Unlock()
		return
	}
	s.lastPurge = s.now()
	s.purgeMu.Unlock()
	if _, err := s.repo.PurgeExpiredJTIs(ctx, s.now()); err != nil {
		s.log.Warn("ci replay purge failed", "error", logger.SanitizeError(err))
	}
}

// ------------------------------------------------------------- run access --

// Authenticate returns the run an unexpired upload token belongs to. The
// run's organization must not be suspended (tenantdom.ErrOrganizationSuspended).
func (s *Service) Authenticate(ctx context.Context, token string) (*cirun.Run, error) {
	if !cirun.LooksLikeToken(token) {
		return nil, cirun.ErrRunNotFound
	}
	run, err := s.repo.GetRunByTokenHash(ctx, cirun.HashToken(token), s.now())
	if err != nil {
		return nil, err
	}
	if err := s.organizationOpen(ctx, run.TenantID); err != nil {
		return nil, err
	}
	return run, nil
}

// SetOrganizationGate wires the organization access gate
// (docs/architecture/organization-suspension.md): no run token is issued
// or accepted for a suspended organization.
func (s *Service) SetOrganizationGate(g tenantdom.AccessGate) { s.orgs = g }

// organizationOpen passes an active organization. Suspended answers
// tenantdom.ErrOrganizationSuspended; a missing one ErrRunNotFound; any other
// error refuses (fail closed).
func (s *Service) organizationOpen(ctx context.Context, tenantID shared.ID) error {
	if s.orgs == nil {
		return nil
	}
	if err := s.orgs.CheckAccess(ctx, tenantID); err != nil {
		if errors.Is(err, tenantdom.ErrOrganizationSuspended) {
			return err
		}
		if errors.Is(err, shared.ErrNotFound) {
			return cirun.ErrRunNotFound
		}
		return fmt.Errorf("organization status: %w", err)
	}
	return nil
}

// ------------------------------------------------------------------ upload --

// applyReport applies a report to the run's repository and records what it
// sighted for the gate. The report may name only the run's repository; the
// branch and commit come from the verified token, never from the report.
// The report's slot on the run was reserved when it was accepted
// (AcceptUpload), so the cap and the verdict are checked there. newSecrets
// collects the upload's new secrets, for its one notice.
func (s *Service) applyReport(ctx context.Context, run *cirun.Run, report *ctis.Report, newSecrets *int) (*ingest.Output, error) {
	if report == nil {
		return nil, fmt.Errorf("%w: report is required", shared.ErrValidation)
	}
	image := scannedImage(report) // before scoping keeps only the repository
	claimedFull := report.Metadata.CoverageType == ctis.CoverageFull
	if err := ScopeReport(report, run); err != nil {
		return nil, err
	}
	kept, addOnly := withholdInventory(report, run, s.defaultBranchUnconfirmed(ctx, run))
	if claimedFull && s.protectedPushRun(ctx, run) {
		// A whole-repository scan of a protected branch is trusted for
		// that branch only: it may mark that branch's occurrences fixed.
		report.Metadata.CoverageType = ctis.CoverageFull
	}
	// A finding created from here on is new with this report. The time is the
	// platform's: a report cannot back-date it.
	since := s.now().UTC().Truncate(time.Microsecond)
	out, err := s.ingester.IngestForCIRun(ctx, run.TenantID, run.ID, run.Repository, report, addOnly)
	if err != nil {
		return nil, err
	}
	out.KeptPackages = kept
	// The findings are stored: their new secrets are announced even when a
	// later step fails. A retry would take them for old ones, and a run
	// already judged is not tried again.
	defer func() {
		*newSecrets += s.raiseSecretExposure(context.WithoutCancel(ctx), run, report, out, since)
	}()
	// A report that was not a trusted full scan, or that dropped an item,
	// keeps the whole run from closing findings (coverage_close.go). Fail
	// closed: the upload is retried when the count cannot be written.
	if report.Metadata.CoverageType != ctis.CoverageFull || out.DroppedItems() {
		if err := s.repo.RecordRunCoverageGap(ctx, run.TenantID, run.ID); err != nil {
			return nil, fmt.Errorf("record run coverage gap: %w", err)
		}
	}
	if err := s.repo.RecordRunReport(ctx, run.TenantID, run.ID, out.SightedFingerprints); err != nil {
		if errors.Is(err, cirun.ErrRunEvaluated) {
			// Judged while this report was ingested: the verdict did not
			// see it, and the job must know.
			return nil, err
		}
		return nil, fmt.Errorf("record run findings: %w", err)
	}
	// The tool block is self-declared: a label on the run, sanitized and
	// capped, never part of an identity.
	if report.Tool != nil && report.Tool.Name != "" {
		label := cirun.ToolLabel{Name: report.Tool.Name, Version: report.Tool.Version, Sources: ingest.ReportFindingSources(report),
			Stated: ingest.ReportStatesTechnique(report), Content: toolContent(report.Tool)}
		if err := s.repo.RecordRunTools(ctx, run.TenantID, run.ID, []cirun.ToolLabel{label}); err != nil {
			s.log.Warn("ci run tools not recorded", "run_id", run.ID.String(), "error", logger.SanitizeError(err))
		}
		// A report that did a capability which failed in an earlier attempt
		// clears that capability, and only that one. What a tool found before
		// it failed again clears nothing.
		if !targetFailed(report) {
			if err := s.repo.ClearCarriedCapabilities(ctx, run.TenantID, run.ID, label); err != nil {
				return nil, fmt.Errorf("clear carried capabilities: %w", err)
			}
		}
		s.refreshPipeline(ctx, run.TenantID, run.PipelineID)
	}
	s.suggestImageLinks(ctx, run, image)
	s.requestInlineIgnores(ctx, run, report)
	s.auditUpload(ctx, run, report, out)
	return out, nil
}

// targetFailed reports whether the report says its scan did not finish.
func targetFailed(report *ctis.Report) bool {
	return slices.ContainsFunc(report.Metadata.Targets, func(t ctis.TargetOutcome) bool { return t.State == ctis.TargetFailed })
}

// toolContent is the content releases (rule packs) a report's tool declared.
func toolContent(t *ctis.Tool) []cirun.ToolContent {
	out := make([]cirun.ToolContent, 0, len(t.Content))
	for _, c := range t.Content {
		out = append(out, cirun.ToolContent{Name: c.Name, Version: c.Version, SHA256: c.SHA256})
	}
	return out
}

// auditUpload records a report the run uploaded: who (the CI identity from
// the verified token), which job, the tool label and the counts.
func (s *Service) auditUpload(ctx context.Context, run *cirun.Run, report *ctis.Report, out *ingest.Output) {
	tool := ""
	if report.Tool != nil {
		tool = cirun.SanitizeLabel(report.Tool.Name, 100)
	}
	ev := auditapp.NewSuccessEvent(auditdom.ActionCIRunResultsUploaded, auditdom.ResourceTypeCIRun, run.ID.String()).
		WithResourceName(run.Repository).
		WithMessage(fmt.Sprintf("CI run on %s at %s uploaded %d finding(s)%s", run.Repository, shortSHA(run.CommitSHA),
			len(report.Findings), nonEmptyPrefix(" from ", tool))).
		WithMetadata("findings", len(report.Findings)).
		WithMetadata("findings_sighted", len(out.SightedFingerprints)).
		WithMetadata("packages_kept_on_run", out.KeptPackages.Total).
		WithMetadata("tool", tool).
		WithMetadata("commit_sha", run.CommitSHA).
		WithMetadata("pipeline_run_id", run.ExternalRunID).
		WithMetadata("job_id", run.ExternalJobID)
	s.logAudit(ctx, run.TenantID, Actor{Email: ciActor(cirun.Claims{Provider: run.Provider, Actor: run.Actor})}, ev)
}

func nonEmptyPrefix(prefix, s string) string {
	if s == "" {
		return ""
	}
	return prefix + s
}

// repoAssetRef is the report-local id of the run's repository asset.
const repoAssetRef = "ci-repository"

// ScopeReport limits a report to the run's repository: every asset must be
// that repository (named with or without the port of its server), or the
// container image the run scanned (else
// ErrReportOutOfScope); every finding is attached to the repository, the
// only asset left, and the branch information is the run's. A CTIS document
// was validated before (DecodeReport), so a reference cleared here is one the
// cut itself broke.
func ScopeReport(report *ctis.Report, run *cirun.Run) error {
	want := asset.NormalizeName(run.Repository, asset.AssetTypeRepository, "")
	reported := cirun.NameWithoutPort(want)
	repoValue, err := ctis.CanonicalRepository(cirun.NameWithoutPort(run.Repository))
	if err != nil {
		return ErrReportOutOfScope
	}
	refs := map[string]bool{}
	repoAsset := ctis.Asset{Type: ctis.AssetTypeRepository}
	first := true
	for i := range report.Assets {
		a := &report.Assets[i]
		if a.Type == ctis.AssetTypeContainerImage {
			// The image a CI job scanned: its findings belong to the
			// repository that builds it.
			refs[a.ID] = true
			continue
		}
		if got := asset.NormalizeName(a.Value, asset.AssetTypeRepository, ""); a.Type != ctis.AssetTypeRepository || (got != want && got != reported) {
			return ErrReportOutOfScope
		}
		if a.ID != "" {
			refs[a.ID] = true
		}
		if first {
			repoAsset, first = *a, false
		}
	}
	repoAsset.ID, repoAsset.Type, repoAsset.Value = repoAssetRef, ctis.AssetTypeRepository, repoValue
	for i := range report.Findings {
		f := &report.Findings[i]
		if f.AssetRef != "" && !refs[f.AssetRef] {
			return ErrReportOutOfScope
		}
		f.AssetRef = repoAssetRef
	}
	report.Assets = []ctis.Asset{repoAsset}
	// Only the repository is left: links between the dropped assets go, and
	// the packages of the build are the repository's.
	report.Relationships = nil
	for i := range report.Dependencies {
		if report.Dependencies[i].AssetRef != "" {
			report.Dependencies[i].AssetRef = repoAssetRef
		}
	}
	report.Metadata.Branch = &ctis.BranchInfo{
		Name:            run.ReportBranch(),
		IsDefaultBranch: run.IsDefaultBranch && !run.Fork,
		CommitSHA:       run.CommitSHA,
		BaseBranch:      run.DefaultBranch,
		RepositoryURL:   "https://" + run.Repository,
	}
	if n := parsePR(run.PullRequest); n > 0 {
		report.Metadata.Branch.PullRequestNumber = n
	}
	// The job decides only what it scanned, never what its scan proves: a
	// full scan closes branch occurrences, so the claim stands only on the
	// default branch here. The service restores it for a protected branch
	// (Service.protectedPushRun); any other branch's job could claim
	// anything, so its report is partial.
	if report.Metadata.CoverageType == ctis.CoverageFull && (!run.IsDefaultBranch || run.Fork) {
		report.Metadata.CoverageType = ctis.CoveragePartial
	}
	ingest.DropDanglingRefs(report)
	return nil
}

// protectedPushRun reports whether the run is a push to a branch the
// repository marks protected (from the code host or an administrator; never
// from the name: anyone who can push can create "release/x"). A pull or
// merge request run, a fork and an unknown branch are not. A lookup that
// fails answers false (the report stays partial).
func (s *Service) protectedPushRun(ctx context.Context, run *cirun.Run) bool {
	if s.branches == nil || run.Fork || run.PullRequest != "" || run.Branch == "" || run.IsDefaultBranch {
		return false
	}
	br, err := s.branches.GetByName(ctx, run.RepositoryAssetID, run.ReportBranch())
	if err != nil || br == nil {
		return false
	}
	return br.IsProtected() && !br.IsDefault()
}

func parsePR(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' || n > 1_000_000_000 {
			return 0
		}
		n = n*10 + int(r-'0')
	}
	return n
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func nonEmpty(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

// CleanBaseRef is the base branch a run records: only for a run that is not
// on the branch itself.
func CleanBaseRef(c cirun.Claims) string {
	b := cirun.CleanBranchName(c.BaseRef)
	if b == c.Branch {
		return ""
	}
	return b
}

// SecretExposureRaiser raises a run's paging secrets (SecretExposure).
type SecretExposureRaiser interface {
	Raise(ctx context.Context, run *cirun.Run, findings []cirun.RunFinding, since time.Time, reopened []shared.ID) int
}

// SetSecretExposure turns on raising the secrets a non-fork run finds as
// organization findings. Without it a branch secret stays as it was ingested.
func (s *Service) SetSecretExposure(x SecretExposureRaiser) { s.secrets = x }

// raiseSecretExposure raises the secret findings a report sighted and returns
// how many secrets are new. Only a report that carries a secret finding costs a
// query. since is when the report began to be applied.
func (s *Service) raiseSecretExposure(ctx context.Context, run *cirun.Run, report *ctis.Report, out *ingest.Output, since time.Time) int {
	if s.secrets == nil || run.Fork || report == nil || out == nil || len(out.SightedFingerprints) == 0 {
		return 0
	}
	hasSecret := false
	for i := range report.Findings {
		if report.Findings[i].Type == ctis.FindingTypeSecret {
			hasSecret = true
			break
		}
	}
	if !hasSecret {
		return 0
	}
	findings, err := s.repo.FindingsByFingerprints(ctx, run.TenantID, run.RepositoryAssetID, out.SightedFingerprints)
	if err != nil {
		s.log.Warn("ci run: secrets not raised", "run_id", run.ID.String(), "error", logger.SanitizeError(err))
		return 0
	}
	return s.raiseSecrets(ctx, run, findings, since, out.ReopenedIDs)
}

// raiseSecrets raises the secrets that page among findings, unless the run is
// of a request whose changes are not known to be the repository's own, and
// returns how many are new. It is safe to call again: a secret already raised
// is not new a second time.
func (s *Service) raiseSecrets(ctx context.Context, run *cirun.Run, findings []cirun.RunFinding, since time.Time, reopened []shared.ID) int {
	if s.secrets == nil || !slices.ContainsFunc(findings, cirun.RunFinding.SecretPages) || !s.ownChanges(ctx, run) {
		return 0
	}
	return s.secrets.Raise(ctx, run, findings, since, reopened)
}

// scannedImage is the container image a CI report scanned: the value of its
// first container_image asset (registry/repository@sha256:digest), or "".
func scannedImage(report *ctis.Report) string {
	if report == nil {
		return ""
	}
	for i := range report.Assets {
		if report.Assets[i].Type == ctis.AssetTypeContainerImage {
			return report.Assets[i].Value
		}
	}
	return ""
}

// refusedOnSharedIssuer reports whether any refusing configuration trusts a
// hosted issuer (cirun.SharedIssuer), or a refusal names no configuration.
func refusedOnSharedIssuer(refusals []*cirun.Refusal, configs []cirun.TrustConfig) bool {
	for _, r := range refusals {
		if r == nil {
			continue
		}
		i := slices.IndexFunc(configs, func(c cirun.TrustConfig) bool { return c.ID == r.ConfigID })
		if r.ConfigID.IsZero() || i < 0 || cirun.SharedIssuer(configs[i].Issuer) {
			return true
		}
	}
	return false
}

// refusalCodes are the distinct codes of the refusals.
func refusalCodes(refusals []*cirun.Refusal) []string {
	out := make([]string, 0, len(refusals))
	for _, r := range refusals {
		if r != nil && !slices.Contains(out, r.Code) {
			out = append(out, r.Code)
		}
	}
	return out
}

// refusalConfigs records which configuration refused with which code (audit
// metadata: the refusals panel offers the fix on that configuration).
func refusalConfigs(refusals []*cirun.Refusal) []map[string]string {
	out := make([]map[string]string, 0, len(refusals))
	for _, r := range refusals {
		if r == nil || r.ConfigID.IsZero() {
			continue
		}
		out = append(out, map[string]string{"id": r.ConfigID.String(), "name": r.ConfigName, "code": r.Code})
	}
	return out
}
