package cirun

import (
	"slices"
	"strings"
	"time"
)

// Judging a refused job again under the current rules, for display only: a
// refusal whose cause an administrator has since removed (a branch pattern
// added, an event listed) should not keep showing as an open problem with a
// fix button. Nothing here admits or re-runs a job; the next exchange is
// always judged by the exchange itself.

// RefusedClaimsVersion marks refusal records that keep every claim the rules
// read (RefusedClaims). Records without it are judged again only where their
// older fields are enough (LegacyRefusalClaims).
const RefusedClaimsVersion = 1

// RefusedClaims are the normalized claims a refusal keeps so the current
// rules can judge it again. They are the values Rules.Admit reads, plus the
// audience and issuer the exchange matched configurations on; never the raw
// token, the jti or anything personal.
type RefusedClaims struct {
	V              int    `json:"v"`
	Provider       string `json:"provider"`
	Issuer         string `json:"issuer"`
	Audience       string `json:"audience"`
	Repository     string `json:"repository"`
	RepositoryID   string `json:"repository_id"`
	OrgID          string `json:"org_id"`
	Ref            string `json:"ref"`
	RefType        string `json:"ref_type"`
	RefProtected   bool   `json:"ref_protected"`
	Branch         string `json:"branch"`
	PullRequest    string `json:"pull_request"`
	HasSHA         bool   `json:"has_sha"`
	SSHRerun       bool   `json:"ssh_rerun"`
	Event          string `json:"event"`
	Environment    string `json:"environment"`
	Workflow       string `json:"workflow"`
	JobWorkflowRef string `json:"job_workflow_ref"`
}

// NewRefusedClaims keeps the claims of a refused job.
func NewRefusedClaims(c Claims) RefusedClaims {
	return RefusedClaims{
		V: RefusedClaimsVersion, Provider: string(c.Provider), Issuer: c.Issuer, Audience: c.Audience,
		Repository: c.Repository, RepositoryID: c.RepositoryID, OrgID: c.OrgID, Ref: c.Ref, RefType: c.RefType,
		RefProtected: c.RefProtected, Branch: c.Branch, PullRequest: c.PullRequest, HasSHA: c.SHA != "",
		SSHRerun: c.SSHRerun, Event: c.Event, Environment: c.Environment, Workflow: c.Workflow,
		JobWorkflowRef: c.JobWorkflowRef,
	}
}

// Map is the audit metadata form (plain values, so the record's hash is the
// same before and after a round trip through the database).
func (rc RefusedClaims) Map() map[string]any {
	return map[string]any{
		"v": rc.V, "provider": rc.Provider, "issuer": rc.Issuer, "audience": rc.Audience,
		"repository": rc.Repository, "repository_id": rc.RepositoryID, "org_id": rc.OrgID, "ref": rc.Ref,
		"ref_type": rc.RefType, "ref_protected": rc.RefProtected, "branch": rc.Branch,
		"pull_request": rc.PullRequest, "has_sha": rc.HasSHA, "ssh_rerun": rc.SSHRerun, "event": rc.Event,
		"environment": rc.Environment, "workflow": rc.Workflow, "job_workflow_ref": rc.JobWorkflowRef,
	}
}

// claims rebuilds the Claims the rules read. The jti is not kept (a
// placeholder stands for it: the token had one, or it was refused as
// missing_claims, which is never judged again).
func (rc RefusedClaims) claims() Claims {
	c := Claims{
		Provider: Provider(rc.Provider), Issuer: rc.Issuer, Audience: rc.Audience, Repository: rc.Repository,
		RepositoryID: rc.RepositoryID, OrgID: rc.OrgID, Ref: rc.Ref, RefType: rc.RefType,
		RefProtected: rc.RefProtected, Branch: rc.Branch, PullRequest: rc.PullRequest, SSHRerun: rc.SSHRerun,
		Event: rc.Event, Environment: rc.Environment, Workflow: rc.Workflow, JobWorkflowRef: rc.JobWorkflowRef,
		JTI: storedValue,
	}
	if rc.HasSHA {
		c.SHA = storedValue
	}
	return c
}

// LegacyRefusalClaims rebuilds the claims of a refusal recorded before
// RefusedClaims were kept, for GitHub and GitLab only: their parsers derive
// the branch and pull request from the ref, and their organization check
// reads nothing the record lacks. What the record cannot tell (GitLab's
// ref_protected, the audience) is left at the value that admits less, so an
// admission of these claims is an admission of the real job; a refusal of
// them proves nothing (the caller treats it as unknown).
func LegacyRefusalClaims(t TokenRefusal) (Claims, bool) {
	m := map[string]any{"iss": t.Issuer, "ref": t.Ref, "environment": t.Environment, "sha": storedValue, "jti": storedValue}
	switch Provider(t.Provider) {
	case ProviderGitHub:
		m["repository"], m["event_name"], m["job_workflow_ref"] = t.Repository, t.Event, t.WorkflowDefinition
	case ProviderGitLab:
		m["project_path"], m["pipeline_source"], m["ci_config_ref_uri"] = t.Repository, t.Event, t.WorkflowDefinition
	default:
		return Claims{}, false
	}
	if t.Repository == "" || t.Ref == "" {
		return Claims{}, false
	}
	return ParseClaims(Provider(t.Provider), m), true
}

// legacyRefusalHolds reports whether a refusal of claims rebuilt from an old
// record is a refusal of the real job: the rule it names reads only what
// the record kept (the rules are checked in order, and every earlier rule
// passed on values that admit less, so it would have passed on the real
// ones too). The ref, repository and event were always kept; the
// environment and pipeline definition since the issuer was; whether the
// ref is protected never was.
func legacyRefusalHolds(code string, t TokenRefusal) bool {
	switch code {
	case RefuseRef, RefuseOwner, RefuseRepository, RefuseEvent, RefuseForkPullRequest, RefuseRepositoryPending:
		return true
	case RefuseEnvironment, RefuseWorkflow:
		return t.Issuer != ""
	}
	return false
}

// soleIssuer is the issuer every enabled configuration of the provider
// trusts, "" when there is none or more than one.
func soleIssuer(configs []TrustConfig, p Provider) string {
	issuer := ""
	for i := range configs {
		if !configs[i].Enabled || configs[i].Provider != p {
			continue
		}
		iss := strings.TrimRight(configs[i].Issuer, "/")
		if issuer != "" && iss != issuer {
			return ""
		}
		issuer = iss
	}
	return issuer
}

// storedValue stands for a claim the record does not keep but the token had.
const storedValue = "stored"

// Rule names AdmittingRule returns (the trust configuration's rule fields).
const (
	ruleRefs                  = "refs"
	ruleRepositories          = "repositories"
	ruleOwners                = "owners"
	ruleAllRepositories       = "all_repositories"
	ruleEnvironments          = "environments"
	ruleEvents                = "events"
	ruleWorkflowRefs          = "workflow_refs"
	ruleAllowForkPullRequests = "allow_fork_pull_requests"
	ruleRequireProtectedRef   = "require_protected_ref"
	ruleNewRepositories       = "new_repositories"
)

// Rejudge states.
const (
	// RejudgeAdmitted: a current, enabled configuration's rules admit the
	// job's claims.
	RejudgeAdmitted = "admitted"
	// RejudgeRefused: every configuration that would see the job still
	// refuses it; Reasons are the codes it would get now.
	RejudgeRefused = "refused"
	// RejudgeUnknown: the refusal cannot be judged again (its cause is not
	// a rule, no configuration of its provider and issuer is left, or an
	// old record the rules refuse on a value it did not keep). The console
	// shows it apart from what is still refused.
	RejudgeUnknown = "unknown"
)

// Rejudgement is what the current rules say about a refused job.
type Rejudgement struct {
	State string
	// Reasons are the codes the current rules refuse with (RejudgeRefused).
	Reasons []string
	// The configuration that admits it now (RejudgeAdmitted), and the rule
	// and entry that removed the old cause ("refs", "feature/*"); Value is
	// empty when the rule no longer limits (its list was cleared).
	ConfigID   string
	ConfigName string
	Rule       string
	Value      string
}

// rejudgeable are the refusal codes the trust rules decide, so a rule change
// can remove them: a project waiting for approval included (approved since by
// its group or name, or the configuration accepts new projects now; blocks
// and automatic acceptances live in the store and are read by the caller).
// Anything else (replay, missing claims, a run cap, a block) is never judged
// again.
var rejudgeable = map[string]bool{
	RefuseOwner: true, RefuseRepository: true, RefuseRef: true, RefuseEnvironment: true,
	RefuseEvent: true, RefuseForkPullRequest: true, RefuseRefNotProtected: true, RefuseWorkflow: true,
	RefuseOrganization: true, RefuseRepositoryPending: true,
}

// RejudgeRefusal judges a refused job again with the tenant's current
// configurations, the way the exchange would: the configurations of its
// issuer and provider that would see its token, in order, the first whose
// rules admit it wins. Display only.
func RejudgeRefusal(t TokenRefusal, configs []TrustConfig, now time.Time) Rejudgement {
	unknown := Rejudgement{State: RejudgeUnknown}
	if len(t.Reasons) == 0 {
		return unknown
	}
	for _, code := range t.Reasons {
		if !rejudgeable[code] {
			return unknown
		}
	}
	var (
		c     Claims
		exact bool
	)
	switch {
	case t.Claims != nil && t.Claims.V >= RefusedClaimsVersion:
		c, exact = t.Claims.claims(), true
	default:
		var ok bool
		if c, ok = LegacyRefusalClaims(t); !ok {
			return unknown
		}
		if c.Issuer == "" {
			// Records written before the issuer was kept: the provider's
			// one issuer, when the tenant trusts only one.
			if c.Issuer = soleIssuer(configs, c.Provider); c.Issuer == "" {
				return unknown
			}
		}
	}
	tried := map[string]string{}
	for _, rc := range t.Configs {
		tried[rc.ID] = rc.Code
	}
	issuer := strings.TrimRight(c.Issuer, "/")
	reaches := func(cfg *TrustConfig) bool {
		return cfg.Enabled && cfg.Provider == c.Provider && strings.TrimRight(cfg.Issuer, "/") == issuer
	}
	// An old record is judged by the configurations that judged it, since
	// its audience was not kept. When none of them is left (the record
	// predates the configurations being kept, or they were deleted and
	// created again), by every configuration of its provider and issuer:
	// the claims rebuilt from it admit less than the real job had, so an
	// admission is still true of the job.
	onlyTried := false
	if !exact {
		for i := range configs {
			if _, ok := tried[configs[i].ID.String()]; ok && reaches(&configs[i]) {
				onlyTried = true
				break
			}
		}
	}
	var (
		reasons  []string
		doubtful bool
	)
	for i := range configs {
		cfg := &configs[i]
		if !reaches(cfg) {
			continue
		}
		code, wasTried := tried[cfg.ID.String()]
		switch {
		case exact:
			// The audience is kept: any configuration the token would reach.
			if cfg.Audience != c.Audience && !cfg.LegacyAccepted(c.Audience, now) {
				continue
			}
		case onlyTried && !wasTried:
			continue
		}
		r := cfg.Rules.Admit(c)
		if r == nil && cfg.Rules.HoldsNewRepositories() && !cfg.Rules.ApprovedRepository(c) {
			// The exchange's next step: a project an all-projects
			// configuration holding new projects has not approved waits.
			r = &Refusal{Code: RefuseRepositoryPending}
		}
		if r != nil {
			if !exact && !legacyRefusalHolds(r.Code, t) {
				doubtful = true
			}
			if !slices.Contains(reasons, r.Code) {
				reasons = append(reasons, r.Code)
			}
			continue
		}
		if code == "" {
			code = t.Reasons[0]
		}
		rule, value := cfg.Rules.AdmittingRule(code, c)
		return Rejudgement{State: RejudgeAdmitted, ConfigID: cfg.ID.String(), ConfigName: cfg.Name, Rule: rule, Value: value}
	}
	if len(reasons) == 0 || doubtful {
		// No configuration left to judge it, or claims rebuilt from an old
		// record whose refusal rests on what it did not keep.
		return unknown
	}
	return Rejudgement{State: RejudgeRefused, Reasons: reasons}
}

// AdmittingRule names the rule that no longer refuses the claims for the
// refusal code, and the entry that now matches ("" when the rule's list is
// empty and no longer limits). Call it on rules that admit the claims.
func (r Rules) AdmittingRule(code string, c Claims) (rule, value string) {
	switch code {
	case RefuseRef:
		for _, p := range r.Refs {
			if refMatch(p, c.Ref) || refMatch(p, c.RefName()) {
				return ruleRefs, p
			}
		}
		return ruleRefs, ""
	case RefuseOwner, RefuseRepository:
		if r.AllRepositories {
			return ruleAllRepositories, ""
		}
		for _, p := range r.Repositories {
			if repoMatch(p, c.Repository) {
				return ruleRepositories, p
			}
		}
		if slices.Contains(r.Owners, c.Owner()) {
			return ruleOwners, c.Owner()
		}
		return ruleRepositories, ""
	case RefuseEnvironment:
		if slices.Contains(r.Environments, c.Environment) {
			return ruleEnvironments, c.Environment
		}
		return ruleEnvironments, ""
	case RefuseEvent:
		if slices.Contains(r.Events, c.Event) {
			return ruleEvents, c.Event
		}
		return ruleEvents, ""
	case RefuseWorkflow:
		def := c.WorkflowDefinition()
		for _, p := range r.WorkflowRefs {
			if workflowRefMatch(p, def) {
				return ruleWorkflowRefs, p
			}
		}
		return ruleWorkflowRefs, ""
	case RefuseForkPullRequest:
		return ruleAllowForkPullRequests, ""
	case RefuseRefNotProtected:
		return ruleRequireProtectedRef, ""
	case RefuseRepositoryPending:
		for _, p := range r.Repositories {
			if repoMatch(p, c.Repository) {
				return ruleRepositories, p
			}
		}
		if slices.Contains(r.Owners, c.Owner()) {
			return ruleOwners, c.Owner()
		}
		return ruleNewRepositories, NewRepositoriesAccept
	}
	return "", ""
}
