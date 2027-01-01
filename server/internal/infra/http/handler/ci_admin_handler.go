package handler

// CI administration (docs/rfcs/RFC-051-ci-runner-identity-and-gate.md): trust
// configurations, CI runs, gate policies and break-glass overrides. Tenant
// from the session; runs and overrides follow the caller's data scope (out of
// scope answers 404).

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// builtinGatePolicies answers the organization's built-in gate policy (warn,
// except for the frozen set that had enforce before warn became the default).
type builtinGatePolicies interface {
	BuiltinGatePolicy(ctx context.Context, tenantID shared.ID) cirun.GatePolicy
}

// CIAdminService is what the CI administration endpoints need.
type CIAdminService interface {
	ListTrustConfigs(ctx context.Context, tenantID shared.ID) ([]cirun.TrustConfig, error)
	GetTrustConfig(ctx context.Context, tenantID, id shared.ID) (*cirun.TrustConfig, error)
	CreateTrustConfig(ctx context.Context, tenantID shared.ID, in cirunapp.TrustConfigInput, a cirunapp.Actor) (*cirun.TrustConfig, error)
	UpdateTrustConfig(ctx context.Context, tenantID, id shared.ID, in cirunapp.TrustConfigInput, a cirunapp.Actor) (*cirun.TrustConfig, error)
	DeleteTrustConfig(ctx context.Context, tenantID, id shared.ID, a cirunapp.Actor) error
	PreviewTrust(ctx context.Context, tenantID shared.ID, in cirunapp.PreviewInput) (*cirunapp.PreviewResult, error)
	ListRuns(ctx context.Context, tenantID shared.ID, f cirun.RunFilter) ([]cirun.Run, int, error)
	GetRun(ctx context.Context, tenantID, id shared.ID) (*cirun.Run, error)
	ListGatePolicies(ctx context.Context, tenantID shared.ID) ([]cirun.GatePolicy, error)
	CreateGatePolicy(ctx context.Context, tenantID shared.ID, in cirunapp.GatePolicyInput, a cirunapp.Actor) (*cirun.GatePolicy, error)
	UpdateGatePolicy(ctx context.Context, tenantID, id shared.ID, in cirunapp.GatePolicyInput, a cirunapp.Actor) (*cirun.GatePolicy, error)
	DeleteGatePolicy(ctx context.Context, tenantID, id shared.ID, reason string, a cirunapp.Actor) error
	CreateOverride(ctx context.Context, tenantID shared.ID, in cirunapp.OverrideInput, a cirunapp.Actor) (*cirun.GateOverride, error)
	ListOverrides(ctx context.Context, tenantID shared.ID, assetID *shared.ID, scope *shared.DataScope) ([]cirun.GateOverride, error)
	GetGatePolicy(ctx context.Context, tenantID, id shared.ID) (*cirun.GatePolicy, error)
	GetOverride(ctx context.Context, tenantID, id shared.ID) (*cirun.GateOverride, error)
	RevokeOverride(ctx context.Context, tenantID, id shared.ID, a cirunapp.Actor) error
}

// CIAdminHandler serves /api/v1/ci administration.
type CIAdminHandler struct {
	svc          CIAdminService
	pipelines    CIPipelineService
	coverage     CICoverageService
	settings     CISettingsService
	codeScan     CICodeScanService
	baseline     CIGateBaselineService
	repoSettings CIRepositorySettingsService
	refusals     CIRefusalService
	// refusalActions: unverified refusals and the allow action.
	refusalActions CIRefusalActions
	// newRepos: new repositories of all-projects trust configurations.
	newRepos  CINewRepositoryService
	dataScope DataScopeEnforcer
	logger    *logger.Logger
}

// SetStepUpGate passes the re-authentication gate to the service: a gate
// policy change that loosens the gate needs step-up.
func (h *CIAdminHandler) SetStepUpGate(g shared.RecentAuthGate) {
	if svc, ok := h.svc.(interface{ SetStepUpGate(shared.RecentAuthGate) }); ok {
		svc.SetStepUpGate(g)
	}
}

// NewCIAdminHandler creates the handler. A nil data-scope enforcer leaves
// the lists unrestricted (tests).
func NewCIAdminHandler(svc CIAdminService, ds DataScopeEnforcer, log *logger.Logger) *CIAdminHandler {
	return &CIAdminHandler{svc: svc, dataScope: ds, logger: log.With("handler", "ci_admin")}
}

// ------------------------------------------------------------------ views --

// CITrustConfigResponse is a trust configuration.
type CITrustConfigResponse struct {
	ID            string      `json:"id"`
	Name          string      `json:"name"`
	Provider      string      `json:"provider"`
	Issuer        string      `json:"issuer"`
	Audience      string      `json:"audience"`
	DefaultBranch string      `json:"default_branch"`
	Rules         cirun.Rules `json:"rules"`
	Enabled       bool        `json:"enabled"`
	LastUsedAt    *time.Time  `json:"last_used_at,omitempty"`
	CreatedAt     time.Time   `json:"created_at"`
	UpdatedAt     time.Time   `json:"updated_at"`
	// OwnerPins (on GET by id) are the organization or namespace ids the
	// configuration pinned at their first admitted exchange; a token naming
	// the same organization with another id is refused.
	OwnerPins []cirun.OwnerPin `json:"owner_pins,omitempty"`
	// LegacyAudience is the audience the configuration had before audiences
	// had to name the organization. Until LegacyAudienceUntil, pipelines
	// that existed then may still request it until they use Audience once.
	LegacyAudience      string     `json:"legacy_audience,omitempty"`
	LegacyAudienceUntil *time.Time `json:"legacy_audience_until,omitempty"`
	// ManageScope: the trusted repositories are repository scope entries
	// linked to the configuration ("Trust and add to scope").
	ManageScope bool `json:"manage_scope"`
	// ScopeEntries are the repository
	// patterns the configuration claims, the scope entry of each and the
	// evidence of the first verified pipeline run under it.
	ScopeEntries []CITrustScopeEntry `json:"scope_entries,omitempty"`
	// Warnings are plain-words notes on a risky configuration (every project
	// of a GitLab: rules.all_repositories).
	Warnings []string `json:"warnings,omitempty"`
	// KeySource is where the provider's signing keys come from: fetch (from
	// the issuer) or pasted (SigningKeys only; nothing is fetched).
	KeySource string `json:"key_source" enums:"fetch,pasted"`
	// SigningKeys is the pasted JWKS document as stored (public keys).
	SigningKeys string `json:"signing_keys,omitempty"`
	// SigningKeyList is the pasted keys' ids and algorithms.
	SigningKeyList []CITrustSigningKey `json:"signing_key_list,omitempty"`
	// SigningKeysUpdatedAt is when the keys were last pasted.
	SigningKeysUpdatedAt *time.Time `json:"signing_keys_updated_at,omitempty"`
	// LastKeyID is the kid of the key that verified the last admitted token.
	LastKeyID string `json:"last_key_id,omitempty"`
	// scopePatterns are the repository patterns the trust claims (for the
	// covered ones, which have no link of their own).
	scopePatterns []string
}

// CITrustSigningKey is one pasted signing key.
type CITrustSigningKey struct {
	KID string `json:"kid"`
	Alg string `json:"alg" enums:"RS256,ES256"`
}

// AllRepositoriesWarning is the note on an all-projects configuration.
const AllRepositoriesWarning = "This configuration accepts CI results from every project on this GitLab, including personal projects any of its users can create. " +
	"A project seen for the first time is accepted automatically, bound to its project id and listed under New repositories, where you can block it or its group; " +
	"turn on \"Tighten: hold new projects until an administrator approves them\" to approve each new project first, and \"Tighten: protected branches and tags only\" to refuse jobs on unprotected branches."

// CITrustScopeEntry is one repository pattern a trust configuration claims.
type CITrustScopeEntry struct {
	Pattern string `json:"pattern"`
	// ScopeTargetID is the scope entry carrying it (empty until the next
	// sync when a person deleted an existing entry the trust had linked).
	ScopeTargetID string `json:"scope_target_id,omitempty"`
	// RemovedAt: a person deleted the scope entry the trust had linked; the
	// trust does not add it again until the pattern is dropped and re-added.
	RemovedAt *time.Time `json:"removed_at,omitempty"`
	// SeenAt and the other seen_* fields: the first verified pipeline run
	// under the pattern (evidence, never required unless the organization
	// turned on ci_scope_requires_proof). SeenRunID and SeenRepository are
	// left out when the caller's data scope does not reach that repository.
	SeenAt         *time.Time `json:"seen_at,omitempty"`
	SeenRunID      string     `json:"seen_run_id,omitempty"`
	SeenRepository string     `json:"seen_repository,omitempty"`
	// CoveredBy is the trust's wider pattern whose scope entry already
	// covers this one (git.example.com/team/* for
	// git.example.com/team/sub/app); the pattern has no entry of its own,
	// and a verified pipeline under it is recorded on the wider pattern.
	CoveredBy string `json:"covered_by,omitempty"`
}

// ciTrustScopeLister is the optional part of the service that lists the
// trusts' scope entries for a reader.
type ciTrustScopeLister interface {
	TrustScopes(ctx context.Context, tenantID shared.ID, trustID *shared.ID, scope *shared.DataScope) (map[string][]scopedom.CITrustLink, error)
}

// withScopes adds each trust's scope entries to the responses, read once for
// all of them (trustID nil) or for the one trust. The evidence's repository
// and run appear only where the caller's data scope reaches that repository.
// Best effort: the configurations are answered without entries on a read
// error.
func (h *CIAdminHandler) withScopes(ctx context.Context, tenantID shared.ID, trustID *shared.ID, resps []CITrustConfigResponse) {
	lister, ok := h.svc.(ciTrustScopeLister)
	if !ok || len(resps) == 0 {
		return
	}
	scope, err := resolveDataScope(ctx, h.dataScope, tenantID)
	if err != nil {
		h.logger.Warn("ci trust scope entries not listed", "error", logger.SanitizeError(err))
		return
	}
	links, err := lister.TrustScopes(ctx, tenantID, trustID, scope)
	if err != nil {
		h.logger.Warn("ci trust scope entries not listed", "error", logger.SanitizeError(err))
		return
	}
	for i := range resps {
		resps[i].ScopeEntries = trustScopeEntries(resps[i].scopePatterns, links[resps[i].ID])
	}
}

// trustScopeEntries is a trust's scope entries: each link, and each pattern
// of the trust that has no entry of its own because a wider pattern of the
// trust holds one (covered_by). A link that only records a person's
// deletion is shown as covered while a wider entry covers it.
func trustScopeEntries(patterns []string, links []scopedom.CITrustLink) []CITrustScopeEntry {
	held := map[string]bool{}
	for _, l := range links {
		if l.TargetID != nil {
			held[l.Pattern] = true
		}
	}
	coveredBy := func(p string) string {
		for _, c := range scopedom.RepositoryCoverers(p, patterns) {
			if held[c] {
				return c
			}
		}
		return ""
	}
	out := make([]CITrustScopeEntry, 0, len(links))
	listed := map[string]bool{}
	for _, l := range links {
		listed[l.Pattern] = true
		e := CITrustScopeEntry{Pattern: l.Pattern, SeenAt: l.SeenAt, SeenRepository: l.SeenRepository, RemovedAt: l.TargetRemovedAt}
		if l.TargetID != nil {
			e.ScopeTargetID = l.TargetID.String()
		} else if c := coveredBy(l.Pattern); c != "" {
			e = CITrustScopeEntry{Pattern: l.Pattern, CoveredBy: c}
		}
		if l.SeenRunID != nil && e.CoveredBy == "" {
			e.SeenRunID = l.SeenRunID.String()
		}
		out = append(out, e)
	}
	for _, p := range patterns {
		p = scopedom.NormalizeRepositoryPattern(p)
		if listed[p] {
			continue
		}
		if c := coveredBy(p); c != "" {
			listed[p] = true
			out = append(out, CITrustScopeEntry{Pattern: p, CoveredBy: c})
		}
	}
	return out
}

// withScope is withScopes for one configuration.
func (h *CIAdminHandler) withScope(ctx context.Context, tenantID shared.ID, resp *CITrustConfigResponse) {
	id, err := shared.IDFromString(resp.ID)
	if err != nil {
		return
	}
	one := []CITrustConfigResponse{*resp}
	h.withScopes(ctx, tenantID, &id, one)
	*resp = one[0]
}

// ciOwnerPinLister is the optional part of the service that lists pins.
type ciOwnerPinLister interface {
	OwnerPins(ctx context.Context, tenantID, id shared.ID) ([]cirun.OwnerPin, error)
}

func toCITrustResponse(c *cirun.TrustConfig) CITrustConfigResponse {
	out := CITrustConfigResponse{ID: c.ID.String(), Name: c.Name, Provider: string(c.Provider), Issuer: c.Issuer,
		Audience: c.Audience, DefaultBranch: c.DefaultBranch, Rules: c.Rules, Enabled: c.Enabled,
		ManageScope: c.ManageScope, LastUsedAt: c.LastUsedAt, CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt,
		LegacyAudience: c.LegacyAudience, LegacyAudienceUntil: c.LegacyAudienceUntil,
		KeySource: string(c.KeySource), SigningKeys: c.SigningKeys, SigningKeysUpdatedAt: c.SigningKeysUpdatedAt,
		LastKeyID: c.LastKeyID, Warnings: trustWarnings(c), scopePatterns: cirun.ScopePatterns(c)}
	if out.KeySource == "" {
		out.KeySource = string(cirun.KeySourceFetch)
	}
	for _, k := range c.SigningKeyList() {
		out.SigningKeyList = append(out.SigningKeyList, CITrustSigningKey{KID: k.KID, Alg: k.Alg})
	}
	return out
}

func trustWarnings(c *cirun.TrustConfig) []string {
	if c.Rules.AllRepositories {
		return []string{AllRepositoriesWarning}
	}
	return nil
}

// CITrustConfigRequest creates or changes a trust configuration.
type CITrustConfigRequest struct {
	Name     string `json:"name"`
	Provider string `json:"provider" enums:"github,gitlab,azure_devops,bitbucket,circleci,jenkins"`
	// Issuer defaults to the provider's public issuer (GitHub, gitlab.com).
	// A self-managed GitLab is its external URL; Azure Pipelines
	// https://vstoken.dev.azure.com/<organization id>; CircleCI
	// https://oidc.circleci.com/org/<organization id>; Bitbucket
	// https://api.bitbucket.org/2.0/workspaces/<workspace>/pipelines-config/identity/oidc;
	// Jenkins the plugin's issuer (<Jenkins URL>/oidc, or its alternate
	// issuer).
	Issuer string `json:"issuer,omitempty"`
	// Audience defaults to openctem:tenant:<tenant id> (Azure Pipelines:
	// api://AzureADTokenExchange, the only one it issues). Bitbucket,
	// CircleCI and Jenkins audiences must contain the tenant id.
	Audience      string      `json:"audience,omitempty"`
	DefaultBranch string      `json:"default_branch,omitempty"`
	Rules         cirun.Rules `json:"rules"`
	Enabled       *bool       `json:"enabled,omitempty"`
	// ManageScope adds the trusted repositories to scope. It needs
	// attack_surface:scope:write (403 otherwise); omitted on create it is
	// on when the caller holds that permission, omitted on a change it stays.
	// The entries follow the organization's scope approval rules.
	ManageScope *bool `json:"manage_scope,omitempty"`
	// KeySource: fetch (the default: the platform fetches the issuer's keys)
	// or pasted (the token is verified with SigningKeys only and nothing is
	// fetched). Omitted on a change it stays.
	KeySource *string `json:"key_source,omitempty" enums:"fetch,pasted"`
	// SigningKeys is the provider's public JWKS document, pasted as served
	// (GitLab: https://<host>/oauth/discovery/keys): at most 64 KiB, 1 to 10
	// RSA (RS256) or P-256 (ES256) keys, each with a unique kid; a key with
	// private parameters is refused. Omitted on a change it stays; empty
	// clears it (key_source must then be fetch).
	SigningKeys *string `json:"signing_keys,omitempty"`
	// ExpectedUpdatedAt (on a change) is the updated_at of the configuration
	// as the caller read it. When the stored configuration has changed since,
	// the change is refused with 409 and the current configuration in
	// details.current, so the caller reloads instead of undoing the other
	// change. Omitted: the change applies to the current version.
	ExpectedUpdatedAt *time.Time `json:"expected_updated_at,omitempty"`
}

// input is the service input of a trust configuration request.
func (req CITrustConfigRequest) input() cirunapp.TrustConfigInput {
	return cirunapp.TrustConfigInput{Name: req.Name, Provider: req.Provider, Issuer: req.Issuer, Audience: req.Audience,
		DefaultBranch: req.DefaultBranch, Rules: req.Rules, Enabled: req.Enabled, ManageScope: req.ManageScope,
		KeySource: req.KeySource, SigningKeys: req.SigningKeys, ExpectedUpdatedAt: req.ExpectedUpdatedAt}
}

// CITrustConfigChangedDetails is the details of a 409 on a change made from
// a stale version: the configuration as it is now.
type CITrustConfigChangedDetails struct {
	Reason  string                `json:"reason" enums:"changed"`
	Current CITrustConfigResponse `json:"current"`
}

// CITrustConfigListResponse lists trust configurations.
type CITrustConfigListResponse struct {
	Data []CITrustConfigResponse `json:"data"`
}

// CIRunResponse is a CI run.
type CIRunResponse struct {
	ID                string `json:"id"`
	TrustConfigID     string `json:"trust_config_id,omitempty"`
	RepositoryAssetID string `json:"repository_asset_id"`
	Provider          string `json:"provider"`
	Repository        string `json:"repository"`
	Ref               string `json:"ref"`
	Branch            string `json:"branch,omitempty"`
	CommitSHA         string `json:"commit_sha"`
	// CommitVerified: the commit comes from the signed token (false: the
	// job reported it; its provider signs none).
	CommitVerified  bool   `json:"commit_verified"`
	PullRequest     string `json:"pull_request,omitempty"`
	DefaultBranch   string `json:"default_branch,omitempty"`
	IsDefaultBranch bool   `json:"is_default_branch"`
	Event           string `json:"event,omitempty"`
	Environment     string `json:"environment,omitempty"`
	Actor           string `json:"actor,omitempty"`
	ExternalRunID   string `json:"external_run_id,omitempty"`
	RunAttempt      string `json:"run_attempt,omitempty"`
	ExternalJobID   string `json:"external_job_id,omitempty"`
	Workflow        string `json:"workflow,omitempty"`
	PipelineURL     string `json:"pipeline_url,omitempty"`
	Fork            bool   `json:"fork"`
	PipelineID      string `json:"pipeline_id,omitempty"`
	// SensorVersion is the runner's version; Tools what its reports
	// declared; ScanFailures what it reported at evaluation. Labels only.
	SensorVersion string        `json:"sensor_version,omitempty"`
	Tools         []CIToolLabel `json:"tools"`
	ScanFailures  *int          `json:"scan_failures,omitempty"`
	TemplateRef   string        `json:"template_ref,omitempty"`
	Status        string        `json:"status"`
	Verdict       string        `json:"verdict,omitempty"`
	// VerdictDetail is the last verdict with its reasons and links (detail
	// view only).
	VerdictDetail *cirunapp.Verdict `json:"verdict_detail,omitempty"`
	EvaluatedAt   *time.Time        `json:"evaluated_at,omitempty"`
	// WouldFail: the verdict passed only because the policy warns or a
	// break-glass override covered the commit (list and detail).
	WouldFail bool `json:"would_fail"`
	// Override is the break-glass override that let the commit pass.
	Override *cirun.GateOverrideView `json:"override,omitempty"`
	// CloseRefusal is why the judged run closed no finding (not_verified,
	// not_a_push, no_pipeline, branch_not_counting, scan_failures,
	// uploads_not_applied, findings_over_cap, no_reports, coverage_gap,
	// lookup_failed, no_one_default_branch); empty when it may close.
	CloseRefusal string `json:"close_refusal,omitempty"`
	// DecorationState is where posting the verdict to the code host stands
	// (pending, posting, posted, skipped, failed; empty when nothing was
	// queued) and DecorationDetail a short explanation.
	DecorationState  string    `json:"decoration_state,omitempty"`
	DecorationDetail string    `json:"decoration_detail,omitempty"`
	ReportsCount     int       `json:"reports_count"`
	FindingsCount    int       `json:"findings_count"`
	CreatedAt        time.Time `json:"created_at"`
}

func toCIRunResponse(r *cirun.Run, withDetail bool) CIRunResponse {
	out := CIRunResponse{ID: r.ID.String(), RepositoryAssetID: r.RepositoryAssetID.String(), Provider: string(r.Provider),
		Repository: r.Repository, Ref: r.Ref, Branch: r.Branch, CommitSHA: r.CommitSHA, CommitVerified: r.CommitVerified,
		PullRequest: r.PullRequest, DefaultBranch: r.DefaultBranch, IsDefaultBranch: r.IsDefaultBranch, Event: r.Event, Environment: r.Environment,
		Actor: r.Actor, ExternalRunID: r.ExternalRunID, RunAttempt: r.RunAttempt,
		ExternalJobID: r.ExternalJobID, Workflow: r.Workflow,
		PipelineURL: r.PipelineURL, Fork: r.Fork, Status: r.Status, Verdict: r.Verdict, EvaluatedAt: r.EvaluatedAt,
		ReportsCount: r.ReportsCount, FindingsCount: r.FindingsCount, CreatedAt: r.CreatedAt}
	if r.TrustConfigID != nil {
		out.TrustConfigID = r.TrustConfigID.String()
	}
	if r.PipelineID != nil {
		out.PipelineID = r.PipelineID.String()
	}
	out.SensorVersion, out.ScanFailures, out.TemplateRef = r.SensorVersion, r.ScanFailures, r.TemplateRef
	out.DecorationState, out.DecorationDetail = r.DecorationState, r.DecorationDetail
	if r.Status == cirun.StatusEvaluated {
		out.CloseRefusal = r.CloseRefusal
	}
	if len(r.VerdictDetail) > 0 {
		var v struct {
			WouldFail bool                    `json:"would_fail"`
			Override  *cirun.GateOverrideView `json:"override"`
		}
		if json.Unmarshal(r.VerdictDetail, &v) == nil {
			out.WouldFail, out.Override = v.WouldFail, v.Override
		}
	}
	out.Tools = make([]CIToolLabel, 0, len(r.Tools))
	for _, t := range r.Tools {
		out.Tools = append(out.Tools, CIToolLabel{Name: t.Name, Version: t.Version})
	}
	if withDetail && len(r.VerdictDetail) > 0 {
		var v cirunapp.Verdict
		if json.Unmarshal(r.VerdictDetail, &v) == nil {
			out.VerdictDetail = &v
		}
	}
	return out
}

// CIGatePolicyResponse is a gate policy.
type CIGatePolicyResponse struct {
	ID              string   `json:"id"`
	ScopeType       string   `json:"scope_type"`
	ScopeID         string   `json:"scope_id,omitempty"`
	Enabled         bool     `json:"enabled"`
	Mode            string   `json:"mode"`
	FailOnSeverity  string   `json:"fail_on_severity"`
	NewFindingsOnly bool     `json:"new_findings_only"`
	FailOnKEV       bool     `json:"fail_on_kev"`
	EPSSThreshold   *float64 `json:"epss_threshold,omitempty"`
	// Modes: block, comment or monitor per capability and per rule id.
	Modes cirun.PolicyModes `json:"modes"`
	// AllowRepoPolicy: repositories' .openctem.yml may tighten the gate and
	// request exceptions.
	AllowRepoPolicy bool `json:"allow_repo_policy"`
	// FixableOnly: a dependency or image vulnerability blocks on severity
	// or EPSS only when a fixed version exists (KEV still blocks).
	FixableOnly bool `json:"fixable_only"`
	// BaselineOnFirstRun records the gate baseline on a repository's first
	// verified default-branch run.
	BaselineOnFirstRun bool `json:"baseline_on_first_run"`
	// BaselineGraceDays: baseline findings block again this many days after
	// the baseline (absent: no end).
	BaselineGraceDays *int `json:"baseline_grace_days,omitempty"`
	// BaselineSecretsBlock: secrets in the baseline still block
	// default-branch runs.
	BaselineSecretsBlock bool `json:"baseline_secrets_block"`
	// FailOnOutage: a CI job fails when the platform cannot be reached after
	// it signed in. Off by default; counts only in mode enforce.
	FailOnOutage bool `json:"fail_on_outage"`
	// Fields are the fields this policy sets; the others are inherited.
	Fields []string `json:"fields"`
	// LockedFields are fields no layer below may loosen.
	LockedFields []string `json:"locked_fields"`
	// Reason says why a repository policy differs from what it inherits.
	Reason string `json:"reason,omitempty"`
	// ExpiresAt ends a repository policy (absent: no end).
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

func toCIPolicyResponse(p *cirun.GatePolicy) CIGatePolicyResponse {
	out := CIGatePolicyResponse{ID: p.ID.String(), ScopeType: p.ScopeType, Enabled: p.Enabled, Mode: p.Mode,
		FailOnSeverity: p.FailOnSeverity, NewFindingsOnly: p.NewFindingsOnly, FailOnKEV: p.FailOnKEV,
		EPSSThreshold: p.EPSSThreshold, Modes: p.Modes, AllowRepoPolicy: p.AllowRepoPolicy, FixableOnly: p.FixableOnly,
		BaselineOnFirstRun: p.BaselineOnFirstRun, BaselineGraceDays: p.BaselineGraceDays, BaselineSecretsBlock: p.BaselineSecretsBlock,
		FailOnOutage: p.FailOnOutage,
		Fields:       nonNilStrings(p.Fields), LockedFields: nonNilStrings(p.LockedFields), Reason: p.Reason, ExpiresAt: p.ExpiresAt,
		CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt}
	if p.ScopeID != nil {
		out.ScopeID = p.ScopeID.String()
	}
	return out
}

// CIGatePolicyListResponse lists the gate policies and the built-in default.
type CIGatePolicyListResponse struct {
	Data []CIGatePolicyResponse `json:"data"`
	// Default is the organization's built-in policy: mode warn, except for the
	// frozen set of organizations that had enforce before warn became the default.
	Default CIGatePolicyResponse `json:"default"`
	// OverrideCounts counts, per field, the active repository policies
	// (among those the caller may see) that set it.
	OverrideCounts map[string]int `json:"override_counts"`
}

// CIGatePolicyRequest creates or changes a gate policy. scope_type and
// scope_id are read on create only.
type CIGatePolicyRequest struct {
	ScopeType       string   `json:"scope_type,omitempty"`
	ScopeID         string   `json:"scope_id,omitempty"`
	Enabled         *bool    `json:"enabled,omitempty"`
	Mode            string   `json:"mode,omitempty"`
	FailOnSeverity  string   `json:"fail_on_severity,omitempty"`
	NewFindingsOnly *bool    `json:"new_findings_only,omitempty"`
	FailOnKEV       *bool    `json:"fail_on_kev,omitempty"`
	EPSSThreshold   *float64 `json:"epss_threshold,omitempty"`
	// Modes, when present, replaces the policy's modes: {"capabilities":
	// {"sast": "comment"}, "rules": {"<rule id>": "monitor"}}. A new secret
	// that is not known to be dead and was not matched by a generic rule always
	// blocks whatever the modes say.
	Modes *cirun.PolicyModes `json:"modes,omitempty"`
	// AllowRepoPolicy allows (default) or forbids repositories'
	// .openctem.yml; any applicable policy forbidding it wins.
	AllowRepoPolicy *bool `json:"allow_repo_policy,omitempty"`
	// FixableOnly: vulnerabilities with no fixed version are listed, not
	// blocking (KEV still blocks). Turning it on loosens the gate.
	FixableOnly *bool `json:"fixable_only,omitempty"`
	// BaselineOnFirstRun records the gate baseline on the first verified
	// default-branch run (turning it on loosens the gate).
	BaselineOnFirstRun *bool `json:"baseline_on_first_run,omitempty"`
	// BaselineGraceDays is replaced on every write (omit it for no end):
	// baseline findings block again this many days (1 to 730) after the
	// baseline. Removing or lengthening it loosens the gate.
	BaselineGraceDays *int `json:"baseline_grace_days,omitempty"`
	// BaselineSecretsBlock: secrets in the baseline still block
	// default-branch runs (turning it off loosens the gate).
	BaselineSecretsBlock *bool `json:"baseline_secrets_block,omitempty"`
	// FailOnOutage: a CI job fails when the platform cannot be reached after
	// it signed in, instead of passing with a warning. Counts only in mode
	// enforce (turning it off loosens the gate).
	FailOnOutage *bool `json:"fail_on_outage,omitempty"`
	// Fields, when present, replaces the fields the policy sets; the others
	// are inherited from the layer above. Absent on create: every field. The
	// organization policy always sets every field.
	Fields *[]string `json:"fields,omitempty"`
	// LockedFields, when present, replaces the fields no layer below may
	// loosen (organization and business unit policies only). Removing a lock
	// loosens the gate.
	LockedFields *[]string `json:"locked_fields,omitempty"`
	// Reason is replaced on every write; a change that loosens a business
	// unit or repository policy needs one (10 to 500 characters).
	Reason string `json:"reason,omitempty"`
	// ExpiresAt is replaced on every write (omit it for no end): a
	// repository policy stops applying then, within 365 days.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// CIGateOverrideResponse is a break-glass override.
type CIGateOverrideResponse struct {
	ID                string     `json:"id"`
	RepositoryAssetID string     `json:"repository_asset_id"`
	CommitSHA         string     `json:"commit_sha"`
	Reason            string     `json:"reason"`
	CreatedBy         string     `json:"created_by,omitempty"`
	ExpiresAt         time.Time  `json:"expires_at"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
	Active            bool       `json:"active"`
	CreatedAt         time.Time  `json:"created_at"`
}

func toCIOverrideResponse(o *cirun.GateOverride, now time.Time) CIGateOverrideResponse {
	return CIGateOverrideResponse{ID: o.ID.String(), RepositoryAssetID: o.RepositoryAssetID.String(), CommitSHA: o.CommitSHA,
		Reason: o.Reason, CreatedBy: o.CreatedByEmail, ExpiresAt: o.ExpiresAt, RevokedAt: o.RevokedAt,
		Active: o.ActiveAt(now), CreatedAt: o.CreatedAt}
}

// CIGateOverrideListResponse lists overrides.
type CIGateOverrideListResponse struct {
	Data []CIGateOverrideResponse `json:"data"`
}

// CIGateOverrideRequest is a break-glass request.
type CIGateOverrideRequest struct {
	RepositoryAssetID string `json:"repository_asset_id"`
	// CommitSHA is the full commit id (40 or 64 hex characters); the
	// override covers exactly that commit.
	CommitSHA string `json:"commit_sha"`
	// Reason is required (10 to 2000 characters) and audited.
	Reason string `json:"reason"`
	// ExpiresInHours defaults to 24, at most 168.
	ExpiresInHours int `json:"expires_in_hours,omitempty"`
}

// ---------------------------------------------------------------- helpers --

func (h *CIAdminHandler) tenant(w http.ResponseWriter, r *http.Request) (shared.ID, bool) {
	id, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		apierror.Unauthorized("Invalid tenant ID").WriteJSON(w)
		return shared.ID{}, false
	}
	return id, true
}

func (h *CIAdminHandler) actor(r *http.Request) cirunapp.Actor {
	ctx := r.Context()
	return cirunapp.Actor{UserID: middleware.GetUserID(ctx), Email: auditActorEmail(ctx), IP: getClientIP(r),
		UserAgent: r.UserAgent(), RequestID: middleware.GetRequestID(r.Context()),
		ScopeWrite:   middleware.HasPermission(ctx, permission.ScopeWrite.String()),
		ScopeApprove: middleware.HasPermission(ctx, permission.ScopeApprove.String()),
		Owner:        middleware.IsOwner(ctx)}
}

func pathID(w http.ResponseWriter, r *http.Request, what string) (shared.ID, bool) {
	id, err := shared.IDFromString(r.PathValue("id"))
	if err != nil {
		apierror.NotFound(what).WriteJSON(w)
		return shared.ID{}, false
	}
	return id, true
}

// ciNarrowRefused refuses a change of a trust that takes repositories out of
// scope, and says what works.
const ciNarrowRefused = "This takes repositories out of scope, which needs access to all assets. " +
	"An API key never has it: an administrator changes, disables or deletes the configuration in the console."

func (h *CIAdminHandler) writeErr(w http.ResponseWriter, err error, what, notFound string) {
	if WriteLimitError(w, err) {
		return
	}
	if errors.Is(err, cirunapp.ErrStepUpUnavailable) {
		err = middleware.ErrStepUpUnavailable
	}
	if writeStepUpError(w, err) {
		return
	}
	switch {
	case errors.Is(err, scopeapp.ErrEntryNeedsFullAccess):
		apierror.New(http.StatusForbidden, apierror.Code(scopeapp.ErrEntryNeedsFullAccess.Code), ciNarrowRefused).WriteJSON(w)
	case errors.Is(err, shared.ErrValidation):
		apierror.BadRequest(ciErrMessage(err)).WriteJSON(w)
	case errors.Is(err, shared.ErrConflict):
		apierror.Conflict(ciErrMessage(err)).WriteJSON(w)
	case errors.Is(err, shared.ErrNotFound):
		apierror.NotFound(notFound).WriteJSON(w)
	case errors.Is(err, shared.ErrForbidden):
		apierror.Forbidden(ciErrMessage(err)).WriteJSON(w)
	default:
		h.logger.Error("ci admin: "+what, "error", logger.SanitizeError(err))
		apierror.InternalServerError("failed to " + what).WriteJSON(w)
	}
}

// ciErrMessage drops the "validation failed: " class prefix.
func ciErrMessage(err error) string {
	msg := err.Error()
	for _, p := range []string{shared.ErrValidation.Error() + ": ", shared.ErrConflict.Error() + ": ", shared.ErrNotFound.Error() + ": "} {
		if len(msg) > len(p) && msg[:len(p)] == p {
			return msg[len(p):]
		}
	}
	return msg
}

func ciWriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// ---------------------------------------------------------- trust configs --

// ListTrustConfigs handles GET /api/v1/ci/trust-configs
// @Summary      List CI trust configurations
// @Description  Which CI pipelines (GitHub Actions, GitLab CI) may exchange their OIDC token for a run upload token.
// @Tags         CI
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  CITrustConfigListResponse
// @Router       /ci/trust-configs [get]
func (h *CIAdminHandler) ListTrustConfigs(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	list, err := h.svc.ListTrustConfigs(r.Context(), tenantID)
	if err != nil {
		h.writeErr(w, err, "list trust configurations", "CI trust configuration")
		return
	}
	out := CITrustConfigListResponse{Data: make([]CITrustConfigResponse, 0, len(list))}
	for i := range list {
		out.Data = append(out.Data, toCITrustResponse(&list[i]))
	}
	h.withScopes(r.Context(), tenantID, nil, out.Data) // one read for every trust
	ciWriteJSON(w, http.StatusOK, out)
}

// GetTrustConfig handles GET /api/v1/ci/trust-configs/{id}
// @Summary      Get a CI trust configuration
// @Tags         CI
// @Produce      json
// @Security     BearerAuth
// @Param        id path string true "Trust configuration ID"
// @Success      200  {object}  CITrustConfigResponse
// @Failure      404  {object}  apierror.Error
// @Router       /ci/trust-configs/{id} [get]
func (h *CIAdminHandler) GetTrustConfig(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	id, ok := pathID(w, r, "CI trust configuration")
	if !ok {
		return
	}
	c, err := h.svc.GetTrustConfig(r.Context(), tenantID, id)
	if err != nil {
		h.writeErr(w, err, "get trust configuration", "CI trust configuration")
		return
	}
	resp := toCITrustResponse(c)
	if lister, ok := h.svc.(ciOwnerPinLister); ok {
		pins, err := lister.OwnerPins(r.Context(), tenantID, id)
		if err != nil {
			h.writeErr(w, err, "list owner pins", "CI trust configuration")
			return
		}
		resp.OwnerPins = pins
	}
	h.withScope(r.Context(), tenantID, &resp)
	ciWriteJSON(w, http.StatusOK, resp)
}

// CreateTrustConfig handles POST /api/v1/ci/trust-configs
// @Summary      Create a CI trust configuration
// @Description  Rules must name at least one owner or repository. Fork pull requests are refused unless allow_fork_pull_requests is set. With key_source pasted, job tokens are verified with the pasted signing_keys only and the provider is never contacted. Audited (pasted keys by their kids).
// @Tags         CI
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body CITrustConfigRequest true "Trust configuration"
// @Success      201  {object}  CITrustConfigResponse
// @Failure      400  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /ci/trust-configs [post]
func (h *CIAdminHandler) CreateTrustConfig(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	limitBody(w, r)
	var req CITrustConfigRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	c, err := h.svc.CreateTrustConfig(r.Context(), tenantID, req.input(), h.actor(r))
	if err != nil {
		h.writeErr(w, err, "create trust configuration", "CI trust configuration")
		return
	}
	resp := toCITrustResponse(c)
	h.withScope(r.Context(), tenantID, &resp)
	ciWriteJSON(w, http.StatusCreated, resp)
}

// UpdateTrustConfig handles PUT /api/v1/ci/trust-configs/{id}
// @Summary      Change a CI trust configuration
// @Description  Replaces the configuration (the provider cannot change). Taking repositories out that it added to scope needs access to all of them (403 SCOPE_ENTRY_NEEDS_FULL_ACCESS). Audited with before and after. Send expected_updated_at (the updated_at you read) to have a change made from a stale version refused with 409.
// @Tags         CI
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        id   path string true "Trust configuration ID"
// @Param        body body CITrustConfigRequest true "Trust configuration"
// @Success      200  {object}  CITrustConfigResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error "expected_updated_at is not the current version (details: CITrustConfigChangedDetails), or the name is taken"
// @Router       /ci/trust-configs/{id} [put]
func (h *CIAdminHandler) UpdateTrustConfig(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	id, ok := pathID(w, r, "CI trust configuration")
	if !ok {
		return
	}
	limitBody(w, r)
	var req CITrustConfigRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	c, err := h.svc.UpdateTrustConfig(r.Context(), tenantID, id, req.input(), h.actor(r))
	if errors.Is(err, cirun.ErrTrustConfigChanged) {
		h.writeTrustChanged(w, r, tenantID, id)
		return
	}
	if err != nil {
		h.writeErr(w, err, "change trust configuration", "CI trust configuration")
		return
	}
	resp := toCITrustResponse(c)
	h.withScope(r.Context(), tenantID, &resp)
	ciWriteJSON(w, http.StatusOK, resp)
}

// writeTrustChanged answers a change made from a stale version: 409 with the
// configuration as it is now (read for the caller's tenant only), so the
// console can reload it.
func (h *CIAdminHandler) writeTrustChanged(w http.ResponseWriter, r *http.Request, tenantID, id shared.ID) {
	cur, err := h.svc.GetTrustConfig(r.Context(), tenantID, id)
	if err != nil {
		h.writeErr(w, err, "get trust configuration", "CI trust configuration")
		return
	}
	resp := toCITrustResponse(cur)
	h.withScope(r.Context(), tenantID, &resp)
	apierror.Conflict(ciErrMessage(cirun.ErrTrustConfigChanged)).
		WithDetails(CITrustConfigChangedDetails{Reason: "changed", Current: resp}).WriteJSON(w)
}

// DeleteTrustConfig handles DELETE /api/v1/ci/trust-configs/{id}
// @Summary      Delete a CI trust configuration
// @Description  Pipelines it admitted can no longer exchange tokens; tokens already issued expire within 15 minutes. The scope entries it added are removed too, which needs access to all assets (403 SCOPE_ENTRY_NEEDS_FULL_ACCESS), so an API key cannot delete such a configuration. Audited.
// @Tags         CI
// @Security     BearerAuth
// @Param        id path string true "Trust configuration ID"
// @Success      204
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Router       /ci/trust-configs/{id} [delete]
func (h *CIAdminHandler) DeleteTrustConfig(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	id, ok := pathID(w, r, "CI trust configuration")
	if !ok {
		return
	}
	if err := h.svc.DeleteTrustConfig(r.Context(), tenantID, id, h.actor(r)); err != nil {
		h.writeErr(w, err, "delete trust configuration", "CI trust configuration")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// -------------------------------------------------------------------- runs --

// ListRuns handles GET /api/v1/ci/runs
// @Summary      List CI runs
// @Description  CI pipeline runs (not sensors), newest first, on the repositories the caller may see.
// @Tags         CI
// @Produce      json
// @Security     BearerAuth
// @Param        repository_asset_id query string false "Repository asset"
// @Param        pipeline_id query string false "CI pipeline (needs scans:ci:read)"
// @Param        verdict query string false "pass, fail or none"
// @Param        provider query string false "github, gitlab, azure_devops, bitbucket, circleci or jenkins"
// @Param        page query int false "Page (default 1)"
// @Param        per_page query int false "Per page (default 25, max 100)"
// @Success      200  {object}  ListResponse[CIRunResponse]
// @Router       /ci/runs [get]
func (h *CIAdminHandler) ListRuns(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	f := cirun.RunFilter{Verdict: q.Get("verdict"), Provider: q.Get("provider")}
	if f.Verdict != "" && f.Verdict != cirun.VerdictPass && f.Verdict != cirun.VerdictFail && f.Verdict != cirun.VerdictNone {
		apierror.BadRequest("verdict must be pass, fail or none").WriteJSON(w)
		return
	}
	if f.Provider != "" && !cirun.Provider(f.Provider).IsValid() {
		apierror.BadRequest("provider must be github, gitlab, azure_devops, bitbucket, circleci or jenkins").WriteJSON(w)
		return
	}
	if v := q.Get("repository_asset_id"); v != "" {
		id, err := shared.IDFromString(v)
		if err != nil {
			apierror.BadRequest("repository_asset_id must be an id").WriteJSON(w)
			return
		}
		f.RepositoryAssetID = &id
	}
	if v := q.Get("pipeline_id"); v != "" {
		// A person who is not shown pipelines cannot ask about one.
		if !middleware.HasPermission(r.Context(), permission.CIRead.String()) {
			apierror.BadRequest("pipeline_id needs scans:ci:read").WriteJSON(w)
			return
		}
		id, err := shared.IDFromString(v)
		if err != nil {
			apierror.BadRequest("pipeline_id must be an id").WriteJSON(w)
			return
		}
		f.PipelineID = &id
	}
	paging, ok := listPage(w, r, 25)
	if !ok {
		return
	}
	f.Page, f.PerPage = paging.Page, min(paging.PerPage, 100)
	scope, err := resolveDataScope(r.Context(), h.dataScope, tenantID)
	if err != nil {
		h.writeErr(w, err, "resolve data scope", "CI run")
		return
	}
	f.DataScope = scope
	runs, total, err := h.svc.ListRuns(r.Context(), tenantID, f)
	if err != nil {
		h.writeErr(w, err, "list CI runs", "CI run")
		return
	}
	data := make([]CIRunResponse, 0, len(runs))
	for i := range runs {
		data = append(data, ciRunFor(r.Context(), &runs[i], false))
	}
	pages := (total + f.PerPage - 1) / f.PerPage
	ciWriteJSON(w, http.StatusOK, ListResponse[CIRunResponse]{Data: data, Total: int64(total), Page: f.Page,
		PerPage: f.PerPage, TotalPages: pages, Links: NewPaginationLinks(r, f.Page, f.PerPage, pages)})
}

// GetRun handles GET /api/v1/ci/runs/{id}
// @Summary      Get a CI run
// @Description  The run with its last verdict (reasons and links). 404 when the repository is outside the caller's data scope. A caller with scans:ci:runs:read only gets no trust configuration, pipeline, gate policy, actor, environment, break-glass reason or code host state, and the findings in the reasons only with findings:read.
// @Tags         CI
// @Produce      json
// @Security     BearerAuth
// @Param        id path string true "Run ID"
// @Success      200  {object}  CIRunResponse
// @Failure      404  {object}  apierror.Error
// @Router       /ci/runs/{id} [get]
func (h *CIAdminHandler) GetRun(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	id, ok := pathID(w, r, "CI run")
	if !ok {
		return
	}
	run, err := h.svc.GetRun(r.Context(), tenantID, id)
	if err != nil {
		h.writeErr(w, err, "get CI run", "CI run")
		return
	}
	if !assetInDataScope(r.Context(), h.dataScope, tenantID, run.RepositoryAssetID) {
		apierror.NotFound("CI run").WriteJSON(w)
		return
	}
	resp := ciRunFor(r.Context(), run, true)
	// A reader who may read exceptions learns which one lacks an approval.
	if namer, ok := h.svc.(shortExceptionNamer); ok && middleware.HasPermission(r.Context(), permission.SuppressionsRead.String()) {
		namer.NameShortExceptions(r.Context(), run, resp.VerdictDetail)
	}
	ciWriteJSON(w, http.StatusOK, resp)
}

// shortExceptionNamer names the exceptions behind the reasons of a verdict
// that are short of approval (*cirunapp.Service).
type shortExceptionNamer interface {
	NameShortExceptions(ctx context.Context, run *cirun.Run, v *cirunapp.Verdict)
}

var _ shortExceptionNamer = (*cirunapp.Service)(nil)

// ---------------------------------------------------------------- policies --

// ListGatePolicies handles GET /api/v1/ci/gate-policies
// @Summary      List CI gate policies
// @Description  The organization's, business units' and repositories' gate policies, and the built-in default used when none applies. The built-in default's mode is warn (report what would fail, never fail) for an organization the gate never judged under it, and enforce once it has.
// @Tags         CI
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  CIGatePolicyListResponse
// @Router       /ci/gate-policies [get]
func (h *CIAdminHandler) ListGatePolicies(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	list, err := h.svc.ListGatePolicies(r.Context(), tenantID)
	if err != nil {
		h.writeErr(w, err, "list gate policies", "CI gate policy")
		return
	}
	def := cirun.DefaultGatePolicy()
	if b, ok := h.svc.(builtinGatePolicies); ok {
		def = b.BuiltinGatePolicy(r.Context(), tenantID)
	}
	out := CIGatePolicyListResponse{Data: make([]CIGatePolicyResponse, 0, len(list)), Default: toCIPolicyResponse(&def),
		OverrideCounts: map[string]int{}}
	now := time.Now()
	// A repository policy names an asset: only callers who may see it. An
	// unrestricted caller (no data scope) sees every one without a check
	// per repository.
	scope, err := resolveDataScope(r.Context(), h.dataScope, tenantID)
	if err != nil {
		h.writeErr(w, err, "resolve data scope", "CI gate policy")
		return
	}
	for i := range list {
		if scope != nil && list[i].ScopeType == cirun.ScopeRepository && list[i].ScopeID != nil &&
			!assetInDataScope(r.Context(), h.dataScope, tenantID, *list[i].ScopeID) {
			continue
		}
		out.Data = append(out.Data, toCIPolicyResponse(&list[i]))
		if list[i].ScopeType == cirun.ScopeRepository && list[i].ActiveAt(now) {
			for _, f := range list[i].Fields {
				out.OverrideCounts[f]++
			}
		}
	}
	ciWriteJSON(w, http.StatusOK, out)
}

// policyScopeAllowed reports whether the caller may manage a policy of this
// scope and writes the refusal: a repository policy only for a repository
// in the caller's data scope (404 otherwise, as for any asset they cannot
// see); an organization or business unit policy only for a caller whose
// data scope is unrestricted (403), since it governs repositories outside
// a restricted scope.
func (h *CIAdminHandler) policyScopeAllowed(w http.ResponseWriter, r *http.Request, tenantID shared.ID, scopeType string, scopeID *shared.ID, notFound string) bool {
	if scopeType == cirun.ScopeRepository {
		if scopeID == nil || !assetInDataScope(r.Context(), h.dataScope, tenantID, *scopeID) {
			apierror.NotFound(notFound).WriteJSON(w)
			return false
		}
		return true
	}
	scope, err := resolveDataScope(r.Context(), h.dataScope, tenantID)
	if err != nil {
		h.writeErr(w, err, "resolve data scope", notFound)
		return false
	}
	if scope.Restricted() {
		apierror.Forbidden("An organization or business unit gate policy needs access to every repository").WriteJSON(w)
		return false
	}
	return true
}

// policyOfCaller loads a policy and checks the caller may manage it.
func (h *CIAdminHandler) policyOfCaller(w http.ResponseWriter, r *http.Request, tenantID, id shared.ID) bool {
	p, err := h.svc.GetGatePolicy(r.Context(), tenantID, id)
	if err != nil {
		h.writeErr(w, err, "load gate policy", "CI gate policy")
		return false
	}
	return h.policyScopeAllowed(w, r, tenantID, p.ScopeType, p.ScopeID, "CI gate policy")
}

func (req CIGatePolicyRequest) input() (cirunapp.GatePolicyInput, error) {
	in := cirunapp.GatePolicyInput{ScopeType: req.ScopeType, Enabled: req.Enabled, Mode: req.Mode,
		FailOnSeverity: req.FailOnSeverity, NewFindingsOnly: req.NewFindingsOnly, FailOnKEV: req.FailOnKEV,
		EPSSThreshold: req.EPSSThreshold, Modes: req.Modes, AllowRepoPolicy: req.AllowRepoPolicy, FixableOnly: req.FixableOnly,
		BaselineOnFirstRun: req.BaselineOnFirstRun, BaselineGraceDays: req.BaselineGraceDays, BaselineSecretsBlock: req.BaselineSecretsBlock,
		FailOnOutage: req.FailOnOutage,
		Fields:       req.Fields, LockedFields: req.LockedFields, Reason: req.Reason, ExpiresAt: req.ExpiresAt}
	if req.Fields != nil && len(*req.Fields) > len(cirun.PolicyFields) || req.LockedFields != nil && len(*req.LockedFields) > len(cirun.PolicyFields) {
		return in, errors.New("too many fields")
	}
	if req.ScopeID != "" {
		id, err := shared.IDFromString(req.ScopeID)
		if err != nil {
			return in, errors.New("scope_id must be an id")
		}
		in.ScopeID = &id
	}
	return in, nil
}

// CreateGatePolicy handles POST /api/v1/ci/gate-policies
// @Summary      Create a CI gate policy
// @Description  One policy per scope (tenant, business_unit or repository). Secrets always fail and accepted risk is always honored. Audited.
// @Tags         CI
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body CIGatePolicyRequest true "Policy"
// @Success      201  {object}  CIGatePolicyResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /ci/gate-policies [post]
func (h *CIAdminHandler) CreateGatePolicy(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	limitBody(w, r)
	var req CIGatePolicyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	in, err := req.input()
	if err != nil {
		apierror.BadRequest(err.Error()).WriteJSON(w)
		return
	}
	if !h.policyScopeAllowed(w, r, tenantID, in.ScopeType, in.ScopeID, "Scope") {
		return
	}
	p, err := h.svc.CreateGatePolicy(r.Context(), tenantID, in, h.actor(r))
	if err != nil {
		h.writeErr(w, err, "create gate policy", "Scope")
		return
	}
	ciWriteJSON(w, http.StatusCreated, toCIPolicyResponse(p))
}

// UpdateGatePolicy handles PATCH /api/v1/ci/gate-policies/{id}
// @Summary      Change a CI gate policy
// @Description  The scope cannot change. epss_threshold is replaced (omit it to clear it). Audited.
// @Tags         CI
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        id   path string true "Policy ID"
// @Param        body body CIGatePolicyRequest true "Changes"
// @Success      200  {object}  CIGatePolicyResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Router       /ci/gate-policies/{id} [patch]
func (h *CIAdminHandler) UpdateGatePolicy(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	id, ok := pathID(w, r, "CI gate policy")
	if !ok {
		return
	}
	limitBody(w, r)
	var req CIGatePolicyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	in, err := req.input()
	if err != nil {
		apierror.BadRequest(err.Error()).WriteJSON(w)
		return
	}
	if !h.policyOfCaller(w, r, tenantID, id) {
		return
	}
	p, err := h.svc.UpdateGatePolicy(r.Context(), tenantID, id, in, h.actor(r))
	if err != nil {
		h.writeErr(w, err, "change gate policy", "CI gate policy")
		return
	}
	ciWriteJSON(w, http.StatusOK, toCIPolicyResponse(p))
}

// DeleteGatePolicy handles DELETE /api/v1/ci/gate-policies/{id}
// @Summary      Delete a CI gate policy
// @Tags         CI
// @Security     BearerAuth
// @Description  A deletion that loosens the gate (what applies afterwards lets findings pass that failed before) needs a recent sign-in and, for a business unit or repository policy, a reason of 10 to 500 characters.
// @Param        id path string true "Policy ID"
// @Param        reason query string false "Why (required when the deletion loosens a business unit or repository policy)"
// @Success      204
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Router       /ci/gate-policies/{id} [delete]
func (h *CIAdminHandler) DeleteGatePolicy(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	id, ok := pathID(w, r, "CI gate policy")
	if !ok {
		return
	}
	if !h.policyOfCaller(w, r, tenantID, id) {
		return
	}
	if err := h.svc.DeleteGatePolicy(r.Context(), tenantID, id, r.URL.Query().Get("reason"), h.actor(r)); err != nil {
		h.writeErr(w, err, "delete gate policy", "CI gate policy")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --------------------------------------------------------------- overrides --

// ListOverrides handles GET /api/v1/ci/gate-overrides
// @Summary      List CI gate break-glass overrides
// @Tags         CI
// @Produce      json
// @Security     BearerAuth
// @Param        repository_asset_id query string false "Repository asset"
// @Success      200  {object}  CIGateOverrideListResponse
// @Router       /ci/gate-overrides [get]
func (h *CIAdminHandler) ListOverrides(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	var assetID *shared.ID
	if v := r.URL.Query().Get("repository_asset_id"); v != "" {
		id, err := shared.IDFromString(v)
		if err != nil {
			apierror.BadRequest("repository_asset_id must be an id").WriteJSON(w)
			return
		}
		assetID = &id
	}
	scope, err := resolveDataScope(r.Context(), h.dataScope, tenantID)
	if err != nil {
		h.writeErr(w, err, "resolve data scope", "CI gate override")
		return
	}
	list, err := h.svc.ListOverrides(r.Context(), tenantID, assetID, scope)
	if err != nil {
		h.writeErr(w, err, "list overrides", "CI gate override")
		return
	}
	now := time.Now()
	out := CIGateOverrideListResponse{Data: make([]CIGateOverrideResponse, 0, len(list))}
	for i := range list {
		out.Data = append(out.Data, toCIOverrideResponse(&list[i], now))
	}
	ciWriteJSON(w, http.StatusOK, out)
}

// CreateOverride handles POST /api/v1/ci/gate-overrides
// @Summary      Break-glass: let one commit pass the CI gate
// @Description  For one commit of one repository, until it expires (default 24 hours, at most 7 days). Requires a reason. Audited at high severity, and again each time it lets a failing run pass. 404 when the repository is outside the caller's data scope.
// @Tags         CI
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body CIGateOverrideRequest true "Override"
// @Success      201  {object}  CIGateOverrideResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Router       /ci/gate-overrides [post]
func (h *CIAdminHandler) CreateOverride(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	limitBody(w, r)
	var req CIGateOverrideRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	assetID, err := shared.IDFromString(req.RepositoryAssetID)
	if err != nil {
		apierror.BadRequest("repository_asset_id must be an id").WriteJSON(w)
		return
	}
	if !assetInDataScope(r.Context(), h.dataScope, tenantID, assetID) {
		apierror.NotFound("Repository").WriteJSON(w)
		return
	}
	if req.ExpiresInHours < 0 || req.ExpiresInHours > int(cirun.MaxOverrideTTL/time.Hour) {
		apierror.BadRequest("expires_in_hours must be between 1 and 168").WriteJSON(w)
		return
	}
	o, err := h.svc.CreateOverride(r.Context(), tenantID, cirunapp.OverrideInput{RepositoryAssetID: assetID,
		CommitSHA: req.CommitSHA, Reason: req.Reason, Duration: time.Duration(req.ExpiresInHours) * time.Hour}, h.actor(r))
	if err != nil {
		h.writeErr(w, err, "create override", "Repository")
		return
	}
	ciWriteJSON(w, http.StatusCreated, toCIOverrideResponse(o, time.Now()))
}

// RevokeOverride handles POST /api/v1/ci/gate-overrides/{id}/revoke
// @Summary      Revoke a CI gate break-glass override
// @Tags         CI
// @Security     BearerAuth
// @Param        id path string true "Override ID"
// @Success      204
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /ci/gate-overrides/{id}/revoke [post]
func (h *CIAdminHandler) RevokeOverride(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	id, ok := pathID(w, r, "CI gate override")
	if !ok {
		return
	}
	o, err := h.svc.GetOverride(r.Context(), tenantID, id)
	if err != nil {
		h.writeErr(w, err, "revoke override", "CI gate override")
		return
	}
	if !assetInDataScope(r.Context(), h.dataScope, tenantID, o.RepositoryAssetID) {
		apierror.NotFound("CI gate override").WriteJSON(w)
		return
	}
	if err := h.svc.RevokeOverride(r.Context(), tenantID, id, h.actor(r)); err != nil {
		h.writeErr(w, err, "revoke override", "CI gate override")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// CITrustPreviewRequest is a draft trust configuration and a sample token.
type CITrustPreviewRequest struct {
	Config CITrustConfigRequest `json:"config"`
	// IDToken is a sample token from a CI job. It is never stored and its
	// id is not recorded: the same token can still be exchanged.
	IDToken string `json:"id_token"`
	// CommitSHA and Repository are the job's own report, as an exchange
	// would send them (used only where the token signs nothing).
	CommitSHA  string `json:"commit_sha,omitempty"`
	Repository string `json:"repository,omitempty"`
}

// PreviewTrustConfig handles POST /api/v1/ci/trust-configs/preview
// @Summary      Preview a CI trust configuration against a sample token
// @Description  Verifies a sample token's signature, issuer and audience against the draft configuration's issuer keys (judged at the token's own issue time, so an expired sample is still shown, flagged expired), shows its claims and the normalized repository, ref, commit and run, and whether the rules would admit it. Nothing is stored; the token's id is not recorded. Rate limited.
// @Tags         CI
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body CITrustPreviewRequest true "Draft configuration and sample token"
// @Success      200  {object}  cirunapp.PreviewResult
// @Failure      400  {object}  apierror.Error
// @Failure      429  {object}  apierror.Error
// @Router       /ci/trust-configs/preview [post]
func (h *CIAdminHandler) PreviewTrustConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	limitBody(w, r)
	var req CITrustPreviewRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.IDToken) == "" {
		apierror.BadRequest("config and id_token are required").WriteJSON(w)
		return
	}
	cfg := req.Config.input()
	cfg.Enabled, cfg.ManageScope = nil, nil
	out, err := h.svc.PreviewTrust(r.Context(), tenantID, cirunapp.PreviewInput{
		Config:  cfg,
		IDToken: strings.TrimSpace(req.IDToken),
		Hints:   cirun.Hints{CommitSHA: req.CommitSHA, Repository: req.Repository},
	})
	if err != nil {
		h.writeErr(w, err, "preview trust configuration", "CI trust configuration")
		return
	}
	ciWriteJSON(w, http.StatusOK, out)
}
