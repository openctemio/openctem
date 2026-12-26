// Package cirun is the domain of CI runs: pipelines that prove who they are
// with their CI provider's OIDC token, upload results for one repository and
// ask the platform for a pass/fail verdict.
//
// Design: docs/rfcs/RFC-051-ci-runner-identity-and-gate.md.
package cirun

import (
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/oidc"
)

// Provider is the CI system that issued the OIDC token.
type Provider string

const (
	ProviderGitHub Provider = "github"
	ProviderGitLab Provider = "gitlab"
)

// GitHubIssuer is the GitHub Actions issuer on github.com. An enterprise
// with a customized issuer uses GitHubIssuer + "/<enterprise slug>", and
// GitHub Enterprise Server https://<host>/_services/token (GitHubHost).
const GitHubIssuer = "https://token.actions.githubusercontent.com"

// gitHubServerIssuerPath is the path of a GitHub Enterprise Server issuer.
const gitHubServerIssuerPath = "/_services/token"

var gitHubEnterpriseSlugRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,99}$`)

// GitHubHost is the code host of a GitHub Actions issuer: the server's host
// for GitHub Enterprise Server, github.com otherwise.
func GitHubHost(issuer string) string {
	if u, err := url.Parse(issuer); err == nil && u.Path == gitHubServerIssuerPath && u.Host != "" {
		return strings.ToLower(u.Host)
	}
	return "github.com"
}

// GitLabDefaultIssuer is the issuer of gitlab.com; a self-managed GitLab
// instance is its own issuer (its external URL).
const GitLabDefaultIssuer = "https://gitlab.com"

// Limits on a trust configuration.
const (
	maxNameLen       = 200
	maxAudienceLen   = 500
	maxRuleEntries   = 100
	maxRuleEntryLen  = 255
	maxBranchNameLen = 255
	// maxWorkflowRefs and maxWorkflowRefLen bound the workflow_refs rule (a
	// GitLab configuration URI names the host, the project and the file).
	maxWorkflowRefs   = 20
	maxWorkflowRefLen = 512
)

// IsValid reports whether p is a supported provider.
func (p Provider) IsValid() bool { return slices.Contains(AllProviders(), p) }

// Rules decide which pipelines a trust configuration admits. A pipeline is
// admitted when every non-empty rule matches. Owners or Repositories must
// name something, except with AllRepositories on a self-managed GitLab (see
// there).
type Rules struct {
	// Owners are the first segment of the repository path: GitHub
	// organizations or users, GitLab top-level groups, the Bitbucket
	// workspace, the Azure Repos organization or the code host owner of a
	// repository built elsewhere. Exact match, case-insensitive.
	Owners []string `json:"owners,omitempty"`
	// Repositories are "owner/name" (GitLab: the full project path). A
	// trailing "/*" admits every repository directly under that path and
	// "/**" every repository below it. Bitbucket: repository UUIDs (the
	// token signs the id, never the name).
	Repositories []string `json:"repositories,omitempty"`
	// Refs are the branches or tags a pipeline may run on: "main",
	// "release/*" ("*" within one part), "feature/**" (any number of parts
	// below), or a full ref ("refs/tags/v*", "refs/heads/**"); see
	// globMatch. Empty admits every ref. A pull request is matched as
	// "pull/<number>" and a detached GitLab merge request pipeline as
	// "merge-requests/<number>"; a GitLab merge request token that names its
	// source branch is matched on that branch.
	Refs []string `json:"refs,omitempty"`
	// Environments, when set, require the job to run in one of these
	// deployment environments (the token's environment claim).
	Environments []string `json:"environments,omitempty"`
	// Events, when set, are the only trigger events admitted (GitHub
	// event_name, GitLab pipeline_source).
	Events []string `json:"events,omitempty"`
	// AllowForkPullRequests admits events that run code from a fork with the
	// base repository's identity (pull_request_target, workflow_run,
	// issue_comment, external_pull_request_event). Off by default.
	AllowForkPullRequests bool `json:"allow_fork_pull_requests,omitempty"`
	// MaxRunsPerHour caps the runs one pipeline of this configuration may
	// start in an hour (every job is a run). 0: MaxPipelineRunsPerHour.
	// Between MinRunsPerHourCap and MaxRunsPerHourCap.
	MaxRunsPerHour int `json:"max_runs_per_hour,omitempty"`
	// RequireProtectedRef admits only pipelines on a protected branch or tag.
	// GitLab: the token's ref_protected claim. GitHub tokens carry no such
	// claim: the job must run in one of Environments (required with this
	// switch), whose deployment branch rules admit only protected refs. Off
	// unless an administrator turns it on: every branch and tag is accepted
	// by default, while findings seen only on a feature branch still stay
	// out of exposure views and baselines come only from counting branches.
	RequireProtectedRef bool `json:"require_protected_ref,omitempty"`
	// WorkflowRefs, when set, admit only jobs that run one of these pipeline
	// definitions: "<path>@<ref>", where the path names the file exactly
	// and the ref is a pattern like Refs. GitHub: the job_workflow_ref
	// claim ("acme/security/.github/workflows/scan.yml@refs/heads/main"),
	// which names the reusable workflow a job calls, so an organization can
	// trust only its central workflow; a pull request that edits or adds a
	// workflow file in the repository runs another definition and is
	// refused. GitLab: the ci_config_ref_uri claim
	// ("gitlab.example.com/grp/ci//scan.yml@refs/heads/main"). Other
	// providers' tokens do not name the definition, so the rule is refused
	// for them when the configuration is saved.
	WorkflowRefs []string `json:"workflow_refs,omitempty"`
	// WorkspaceUUID is the Bitbucket workspace's immutable id (required for
	// Bitbucket): the issuer names the workspace by its slug, which a
	// renamed workspace gives up to whoever takes it next.
	WorkspaceUUID string `json:"workspace_uuid,omitempty"`
	// AllRepositories ("Every project on this GitLab") admits projects of
	// any group of a self-managed GitLab without naming its groups. Refused
	// for gitlab.com and every other provider: on a shared issuer it would
	// admit anyone in the world. A project seen for the first time is a new
	// repository: accepted automatically (NewRepositories accept, the
	// default: recorded as approved, bound to the ids it was seen with,
	// listed with a Block button) or held until an administrator approves
	// it (NewRepositories hold). Owners and Repositories hold what an
	// administrator approved by hand. Approved projects, automatic ones
	// included, reach scope (ManageScope).
	AllRepositories bool `json:"all_repositories,omitempty"`
	// NewRepositories (with AllRepositories) decides a project seen for the
	// first time: NewRepositoriesAccept (also when empty) or
	// NewRepositoriesHold. See HoldsNewRepositories.
	NewRepositories string `json:"new_repositories,omitempty"`
	// AdmitNewRepositories is the switch NewRepositories replaced (admit a
	// new project's runs before approval, without scope). Kept so a stored
	// value is still read where it decides something: the upgrade of
	// existing connections. The exchange does not read it.
	AdmitNewRepositories bool `json:"admit_new_repositories,omitempty"`
	// NotifyNewGroups (with AllRepositories) tells the organization's
	// administrators, in the app and on its channels subscribed to
	// ci.new_repository_group, when a project of a group not seen before asks.
	NotifyNewGroups bool `json:"notify_new_groups,omitempty"`
}

// What an all-projects configuration does with a project seen for the first
// time (Rules.NewRepositories).
const (
	// NewRepositoriesAccept approves it automatically: its runs are admitted
	// and imported, it is recorded as approved by "automatic" with the
	// project id it was seen with, audited, and listed with a Block button.
	NewRepositoriesAccept = "accept"
	// NewRepositoriesHold refuses its jobs (repository_pending_approval)
	// until an administrator approves the project or its group.
	NewRepositoriesHold = "hold"
)

// HoldsNewRepositories reports whether an all-projects configuration holds a
// new project until an administrator approves it. False (accept) when
// NewRepositories is empty: blocking work is something an organization turns
// on, never the default.
func (r Rules) HoldsNewRepositories() bool {
	return r.AllRepositories && r.NewRepositories == NewRepositoriesHold
}

// AcceptsNewRepositories reports whether an all-projects configuration
// accepts a new project automatically.
func (r Rules) AcceptsNewRepositories() bool {
	return r.AllRepositories && !r.HoldsNewRepositories()
}

// TrustConfig is one tenant's trust in one CI issuer.
type TrustConfig struct {
	ID       shared.ID
	TenantID shared.ID
	Name     string
	Provider Provider
	Issuer   string
	Audience string
	Rules    Rules
	// DefaultBranch is the repositories' default branch when the platform
	// does not know it yet: the baseline the gate compares pull requests
	// with. A pipeline cannot set it.
	DefaultBranch string
	Enabled       bool
	// ManageScope: the repositories the trust names are repository scope
	// entries linked to it (ScopePatterns), kept in step and retired with
	// it. On by default ("Trust and add to scope").
	ManageScope bool
	CreatedBy   *shared.ID
	LastUsedAt  *time.Time
	CreatedAt   time.Time
	UpdatedAt   time.Time
	// LegacyAudience is the audience a GitHub or GitLab configuration had
	// before audiences had to name the tenant (migration
	// ci_tenant_bound_audience). Until LegacyAudienceUntil, a pipeline that
	// existed then and has not yet exchanged a token with Audience may still
	// use it; its first exchange with Audience ends that for it.
	LegacyAudience      string
	LegacyAudienceUntil *time.Time
	// KeySource is where the provider's signing keys come from: fetched
	// from the issuer (the default) or the keys an administrator pasted.
	KeySource KeySource
	// SigningKeys is the JWKS document an administrator pasted, stored as
	// pasted (public keys, not a secret). Used only with KeySourcePasted.
	SigningKeys string
	// SigningKeysUpdatedAt is when SigningKeys last changed.
	SigningKeysUpdatedAt *time.Time
	// LastKeyID is the kid of the key that verified the last admitted token.
	LastKeyID string
}

// KeySource is where a trust configuration's signing keys come from.
type KeySource string

const (
	// KeySourceFetch fetches the issuer's discovery document and keys.
	KeySourceFetch KeySource = "fetch"
	// KeySourcePasted verifies with the pasted keys only and never fetches.
	KeySourcePasted KeySource = "pasted"
)

// PastedKeys parses the configuration's pasted keys: nil without
// KeySourcePasted. A stored document that no longer parses is an error (the
// caller refuses the token: fail closed).
func (c *TrustConfig) PastedKeys() (*oidc.StaticKeySet, error) {
	if c.KeySource != KeySourcePasted {
		return nil, nil
	}
	return oidc.ParseStaticJWKS([]byte(c.SigningKeys))
}

// SigningKeyIDs lists the kids of the stored signing keys (empty when there
// are none or they do not parse).
func (c *TrustConfig) SigningKeyIDs() []string {
	return c.SigningKeyList().kids()
}

// SigningKeyList lists the stored signing keys' kids and algorithms.
func (c *TrustConfig) SigningKeyList() PastedKeyList {
	if strings.TrimSpace(c.SigningKeys) == "" {
		return nil
	}
	set, err := oidc.ParseStaticJWKS([]byte(c.SigningKeys))
	if err != nil {
		return nil
	}
	return PastedKeyList(set.Keys())
}

// PastedKeyList is the kids and algorithms of a pasted key set.
type PastedKeyList []oidc.PastedKey

func (l PastedKeyList) kids() []string {
	out := make([]string, len(l))
	for i, k := range l {
		out[i] = k.KID
	}
	return out
}

// LegacyAccepted reports whether a token with the audience may still be
// admitted as the configuration's legacy audience at the time.
func (c *TrustConfig) LegacyAccepted(audience string, now time.Time) bool {
	return c.LegacyAudience != "" && audience == c.LegacyAudience && audience != c.Audience &&
		c.LegacyAudienceUntil != nil && now.Before(*c.LegacyAudienceUntil)
}

// RunsPerHourCap is the runs one pipeline of the configuration may start in
// an hour: its own cap, else MaxPipelineRunsPerHour.
func (c *TrustConfig) RunsPerHourCap() int {
	if n := c.Rules.MaxRunsPerHour; n >= MinRunsPerHourCap && n <= MaxRunsPerHourCap {
		return n
	}
	return MaxPipelineRunsPerHour
}

// DefaultAudiencePrefix comes before the organization id in DefaultAudience.
const DefaultAudiencePrefix = "openctem:tenant:"

// DefaultAudience is the audience a new trust configuration expects when the
// administrator does not choose one. It names the tenant, so a token minted
// for one organization is useless to another.
func DefaultAudience(tenantID shared.ID) string {
	return DefaultAudiencePrefix + tenantID.String()
}

// audienceSpace is what a paste adds around a value.
const audienceSpace = " \t\r\n"

// NormalizeAudience is the form audiences are compared and stored in: without
// a space, tab or line break at either end, and, in the default form, around
// the organization id (a space at the start of the pasted id lands after the
// colon). A pipeline builds its audience from a pasted id, and the id itself
// is trimmed wherever it is read. Nothing else is changed: white space inside
// a value, its case and every other character still count. An audience without
// a value is empty, which matches nothing.
func NormalizeAudience(aud string) string {
	aud = strings.Trim(aud, audienceSpace)
	id, ok := strings.CutPrefix(aud, DefaultAudiencePrefix)
	if !ok {
		return aud
	}
	if id = strings.Trim(id, audienceSpace); id == "" {
		return ""
	}
	return DefaultAudiencePrefix + id
}

// Normalize trims and canonicalizes the configuration in place.
func (c *TrustConfig) Normalize() {
	c.Name = strings.TrimSpace(c.Name)
	c.Issuer = strings.TrimRight(strings.TrimSpace(c.Issuer), "/")
	c.Audience = NormalizeAudience(c.Audience)
	c.DefaultBranch = strings.TrimSpace(c.DefaultBranch)
	if c.KeySource == "" {
		c.KeySource = KeySourceFetch
	}
	if strings.TrimSpace(c.SigningKeys) == "" {
		c.SigningKeys = ""
	}
	if c.DefaultBranch == "" {
		c.DefaultBranch = "main"
	}
	c.Rules = c.Rules.normalized()
	if c.Provider == ProviderBitbucket || c.Provider == ProviderAzureDevOps || c.Provider == ProviderCircleCI {
		// Their issuers are lower case; a pasted organization id or
		// workspace may not be.
		c.Issuer = strings.ToLower(c.Issuer)
	}
	if repositoriesByID(c.Provider) {
		for i, r := range c.Rules.Repositories {
			c.Rules.Repositories[i] = NormalizeUUID(r)
		}
	}
	if c.Provider == ProviderBitbucket {
		for i, e := range c.Rules.Environments {
			c.Rules.Environments[i] = NormalizeUUID(e)
		}
	}
	c.Rules.WorkspaceUUID = NormalizeUUID(c.Rules.WorkspaceUUID)
	if c.Issuer == "" {
		switch c.Provider {
		case ProviderGitHub:
			c.Issuer = GitHubIssuer
		case ProviderGitLab:
			c.Issuer = GitLabDefaultIssuer
		}
	}
	if c.Audience == "" {
		switch {
		case c.Provider == ProviderAzureDevOps:
			c.Audience = AzureDevOpsAudience
		case !c.TenantID.IsZero():
			c.Audience = DefaultAudience(c.TenantID)
		}
	}
}

func (r Rules) normalized() Rules {
	clean := func(in []string, lower bool) []string {
		out := make([]string, 0, len(in))
		for _, v := range in {
			v = strings.Trim(strings.TrimSpace(v), "/")
			if lower {
				v = strings.ToLower(v)
			}
			if v != "" && !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
		return out
	}
	r.Owners = clean(r.Owners, true)
	r.Repositories = clean(r.Repositories, true)
	r.Refs = clean(r.Refs, false)
	r.Environments = clean(r.Environments, false)
	r.Events = clean(r.Events, true)
	refs := make([]string, 0, len(r.WorkflowRefs))
	for _, v := range r.WorkflowRefs {
		if v = strings.TrimSpace(v); v != "" && !slices.Contains(refs, v) {
			refs = append(refs, v)
		}
	}
	r.WorkflowRefs = refs
	r.NewRepositories = strings.ToLower(strings.TrimSpace(r.NewRepositories))
	if !r.AllRepositories {
		r.NewRepositories = ""
	}
	return r
}

// Validate checks a normalized configuration. Every error wraps
// shared.ErrValidation.
func (c *TrustConfig) Validate() error {
	invalid := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", shared.ErrValidation, fmt.Sprintf(format, a...))
	}
	if c.Name == "" || len(c.Name) > maxNameLen {
		return invalid("name is required (at most %d characters)", maxNameLen)
	}
	if !c.Provider.IsValid() {
		return invalid("provider must be one of github, gitlab, azure_devops, bitbucket, circleci or jenkins")
	}
	if err := validateProviderIssuer(c.Provider, c.Issuer); err != nil {
		return invalid("issuer %v", err)
	}
	if c.Audience == "" || len(c.Audience) > maxAudienceLen || strings.ContainsAny(c.Audience, " \t\r\n") {
		return invalid("audience is required, without spaces (at most %d characters)", maxAudienceLen)
	}
	if err := c.validateProviderRules(); err != nil {
		return invalid("%v", err)
	}
	if len(c.DefaultBranch) > maxBranchNameLen || strings.ContainsAny(c.DefaultBranch, " \t\r\n*?[") {
		return invalid("default_branch must be a branch name")
	}
	if err := c.validateSigningKeys(); err != nil {
		return invalid("%v", err)
	}
	return c.Rules.validate()
}

// validateProviderRules refuses what the provider's token cannot back: an
// audience shared with other services, a rule on a claim the token never
// carries (it would refuse every job), a protected-ref switch the token
// cannot prove.
func (c *TrustConfig) validateProviderRules() error {
	p := c.Provider
	switch {
	case p == ProviderAzureDevOps && c.Audience != AzureDevOpsAudience:
		return fmt.Errorf("an Azure Pipelines token always carries the audience %s", AzureDevOpsAudience)
	case TenantBoundAudience(p) && (c.TenantID.IsZero() || !strings.Contains(c.Audience, c.TenantID.String())):
		return fmt.Errorf("the audience must contain the organization id (default %s), so that a token "+
			"minted for this organization is refused by any other", DefaultAudience(c.TenantID))
	case p == ProviderBitbucket && !uuidRE.MatchString(c.Rules.WorkspaceUUID):
		return fmt.Errorf("workspace_uuid is required for Bitbucket: the workspace's UUID")
	case p != ProviderBitbucket && c.Rules.WorkspaceUUID != "":
		return fmt.Errorf("workspace_uuid applies to Bitbucket only")
	case len(c.Rules.Events) > 0 && !hasEventClaim(p):
		return fmt.Errorf("events: this provider's token does not name the trigger event")
	case len(c.Rules.Environments) > 0 && !hasEnvironmentClaim(p):
		return fmt.Errorf("environments: this provider's token does not name a deployment environment")
	case len(c.Rules.WorkflowRefs) > 0 && !hasWorkflowRefClaim(p):
		return fmt.Errorf("workflow_refs: this provider's token does not name the pipeline definition")
	case c.Rules.AllRepositories && (p != ProviderGitLab || SharedIssuer(c.Issuer)):
		return fmt.Errorf("all_repositories: only for a self-managed GitLab; on a shared issuer (gitlab.com, " +
			"GitHub, other hosted providers) it would admit anyone's projects, so list the groups or projects instead")
	}
	if len(c.Rules.WorkflowRefs) > maxWorkflowRefs {
		return fmt.Errorf("workflow_refs: at most %d entries", maxWorkflowRefs)
	}
	for _, w := range c.Rules.WorkflowRefs {
		if err := validateWorkflowRef(p, w); err != nil {
			return fmt.Errorf("workflow_refs: %q %v", w, err)
		}
	}
	if repositoriesByID(p) {
		for _, r := range c.Rules.Repositories {
			if !uuidRE.MatchString(r) {
				return fmt.Errorf("repositories: %q must be a repository UUID (the token signs the id, never the name)", r)
			}
		}
		for _, e := range c.Rules.Environments {
			if !uuidRE.MatchString(e) {
				return fmt.Errorf("environments: %q must be a deployment environment UUID", e)
			}
		}
	}
	if c.Rules.RequireProtectedRef {
		switch protectedRefFrom(p) {
		case protectedRefNone:
			return fmt.Errorf("require_protected_ref: this provider's token does not say whether a ref is protected; " +
				"list the refs instead")
		case protectedRefEnvironment:
			if len(c.Rules.Environments) == 0 {
				return fmt.Errorf("require_protected_ref needs environments: list the deployment environments " +
					"whose rules admit only protected branches and tags")
			}
		}
	}
	return nil
}

// validateSigningKeys checks the key source and, when keys are stored, the
// pasted document (ParseStaticJWKS: size, count, key types, no private
// material, unique kids). Pasted keys are required with KeySourcePasted.
func (c *TrustConfig) validateSigningKeys() error {
	switch c.KeySource {
	case KeySourceFetch, KeySourcePasted:
	default:
		return fmt.Errorf("key_source must be fetch or pasted")
	}
	if c.SigningKeys == "" {
		if c.KeySource == KeySourcePasted {
			return fmt.Errorf("signing_keys: paste the provider's signing keys (the JWKS document) to use pasted keys")
		}
		return nil
	}
	if _, err := oidc.ParseStaticJWKS([]byte(c.SigningKeys)); err != nil {
		return fmt.Errorf("signing_keys: %v", err)
	}
	return nil
}

func (r Rules) validate() error {
	invalid := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", shared.ErrValidation, fmt.Sprintf(format, a...))
	}
	if len(r.Owners) == 0 && len(r.Repositories) == 0 && !r.AllRepositories {
		return invalid("rules must name at least one owner or repository")
	}
	if r.MaxRunsPerHour != 0 && (r.MaxRunsPerHour < MinRunsPerHourCap || r.MaxRunsPerHour > MaxRunsPerHourCap) {
		return invalid("max_runs_per_hour: between %d and %d, or 0 for the default %d", MinRunsPerHourCap, MaxRunsPerHourCap, MaxPipelineRunsPerHour)
	}
	if !r.AllRepositories && (r.AdmitNewRepositories || r.NotifyNewGroups) {
		return invalid("admit_new_repositories and notify_new_groups apply with all_repositories only")
	}
	switch r.NewRepositories {
	case "", NewRepositoriesAccept, NewRepositoriesHold:
	default:
		return invalid("new_repositories must be %s or %s", NewRepositoriesAccept, NewRepositoriesHold)
	}
	for name, list := range map[string][]string{
		"owners": r.Owners, "repositories": r.Repositories, "refs": r.Refs,
		"environments": r.Environments, "events": r.Events,
	} {
		if len(list) > maxRuleEntries {
			return invalid("%s: at most %d entries", name, maxRuleEntries)
		}
		for _, v := range list {
			if len(v) > maxRuleEntryLen || strings.ContainsAny(v, " \t\r\n") {
				return invalid("%s: %q is not a valid entry", name, v)
			}
		}
	}
	for _, o := range r.Owners {
		if strings.ContainsAny(o, "/*?[") {
			return invalid("owners: %q must be one organization or group name, without wildcards", o)
		}
	}
	for _, repo := range r.Repositories {
		if uuidRE.MatchString(repo) {
			continue // a repository id (Bitbucket)
		}
		segs := strings.Split(repo, "/")
		if len(segs) < 2 {
			return invalid("repositories: %q must be owner/name", repo)
		}
		// A wildcard may not stand for the owner: the owner is what ties
		// the rule to an organization the tenant controls.
		if strings.ContainsAny(segs[0], "*?[") {
			return invalid("repositories: %q may not use a wildcard for the owner", repo)
		}
		for _, s := range segs {
			if s == "" {
				return invalid("repositories: %q has an empty segment", repo)
			}
			if _, err := path.Match(s, ""); err != nil {
				return invalid("repositories: %q is not a valid pattern", repo)
			}
		}
	}
	for _, ref := range r.Refs {
		if err := validateGlob(ref); err != nil {
			return invalid("refs: %q %v", ref, err)
		}
	}
	return nil
}

// validateWorkflowRef checks one workflow_refs entry: "<path>@<ref
// pattern>". The path is exact (no wildcard): it names the one definition
// the organization controls. GitHub: owner/repository/.github/workflows/
// <file>. GitLab: <host>/<project path>//<file>.
func validateWorkflowRef(p Provider, w string) error {
	if len(w) > maxWorkflowRefLen || strings.ContainsAny(w, " \t\r\n") {
		return fmt.Errorf("is not a valid entry (at most %d characters, no spaces)", maxWorkflowRefLen)
	}
	file, ref, ok := cutWorkflowRef(w)
	if !ok || file == "" || ref == "" {
		return fmt.Errorf("must be <path>@<ref>")
	}
	if strings.ContainsAny(file, "*?[") {
		return fmt.Errorf("may use a wildcard only in the ref")
	}
	if err := validateGlob(ref); err != nil {
		return fmt.Errorf("has an invalid ref pattern: it %v", err)
	}
	switch p {
	case ProviderGitHub:
		segs := strings.Split(file, "/")
		if len(segs) < 5 || segs[0] == "" || segs[1] == "" || segs[2] != ".github" || segs[3] != "workflows" || segs[len(segs)-1] == "" {
			return fmt.Errorf("must be owner/repository/.github/workflows/<file>@<ref>")
		}
	case ProviderGitLab:
		project, cfg, ok := strings.Cut(file, "//")
		if !ok || cfg == "" || strings.Count(project, "/") < 2 {
			return fmt.Errorf("must be <host>/<project path>//<file>@<ref>")
		}
	}
	return nil
}

// cutWorkflowRef splits "<path>@<ref>" at the last '@' (a path may not
// contain one, a GitLab project path can).
func cutWorkflowRef(w string) (file, ref string, ok bool) {
	i := strings.LastIndexByte(w, '@')
	if i < 0 {
		return "", "", false
	}
	return w[:i], w[i+1:], true
}

// validateIssuerURL accepts https://host[:port][/path] without credentials,
// query or fragment.
func validateIssuerURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("must be an https URL without credentials, query or fragment")
	}
	return nil
}

// IssuerHost is the host part of the configuration's issuer, used to name
// GitLab repositories ("gitlab.example.com/group/project").
func IssuerHost(issuer string) string {
	u, err := url.Parse(issuer)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Host)
}

// OwnerPin is the immutable id a trust configuration pinned for an
// organization or namespace name at its first admitted exchange.
type OwnerPin struct {
	OwnerName string    `json:"owner_name"`
	OwnerID   string    `json:"owner_id"`
	PinnedAt  time.Time `json:"pinned_at"`
}
