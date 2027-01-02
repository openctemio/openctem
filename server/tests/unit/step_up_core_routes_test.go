package unit

import (
	"sort"
	"strings"
	"testing"
)

// Re-verification (step-up) tiers by route (docs/architecture/step-up-reauth.md).
//
// Owner decision 2026-12-12: a small core of actions always asks (the
// critical tier: every time or once per 10 minutes, never off); every other
// action behind step-up is sensitive, which is off for a new organization
// and for an organization without a saved policy. This file is the one place
// that lists both: stepUpCoreRoutes is exactly the set of routes mounted with
// requireStepUp(), and stepUpMovedToSensitive is every route that was
// critical before the decision and is now mounted with
// requireStepUpSensitive(). What each list does (refused outside the
// window, admitted with no saved policy, an API key refused) is proven in
// internal/infra/http/routes/step_up_routes_test.go.
//
// The pentest campaign routes (registered on a campaign sub-router the AST
// walk does not read) are covered there only: revealing a campaign secret is
// core, deleting one is sensitive.

// stepUpCoreRoutes is the critical core, each with why a stolen session
// must not reach it without a fresh proof: it would take the organization or
// keep a way back in. Adding a route here is a security decision.
var stepUpCoreRoutes = map[string]string{
	// A one-way change of the priority of every affected finding.
	"POST /api/v1/sla-policies/control-lowering/apply": "ends the notice period early: a one-way priority change across the organization",
	// Deleting the organization; ownership.
	"DELETE /api/v1/tenants/{tenant}/":                                      "deletes the organization",
	"POST /api/v1/organization/ownership-transfer/":                         "starts handing the organization to another member",
	"POST /api/v1/organization/ownership-transfer/approve":                  "accepts ownership of the organization",
	"POST /api/v1/me/ownership-invitations/{id}/accept":                     "makes the caller an owner",
	"PATCH /api/v1/tenants/{tenant}/settings/security":                      "two-factor requirement, SSO enforcement, IP allowlist, allowed domains, this policy",
	"POST /api/v1/tenants/{tenant}/settings/sso/changes/{changeId}/approve": "installs who can sign in",
	"PUT /api/v1/organization/settings/domains/{domain_id}/signup-policy":   "decides who may join and who must use SSO",
	"PUT /api/v1/scim-tokens/group-mappings":                                "decides which role a directory group's members get",
	// Turning off the rules that ask a second person.
	"PATCH /api/v1/organization/settings/second-person/": "removes the second person from decisions",
	// Where scan traffic goes: a pool is a possible interception point for all of it.
	"POST /api/v1/proxy-pools/":                              "creates a pool every scan can be routed through",
	"PATCH /api/v1/proxy-pools/{id}":                         "changes a pool or the organization default path",
	"PUT /api/v1/proxy-pools/{id}/endpoints":                 "replaces a pool's proxies and credentials",
	"PATCH /api/v1/proxy-pools/{id}/endpoints/{endpoint_id}": "turns a proxy on or off in a pool",
	"PUT /api/v1/proxy-pools/assignments/{sensor_id}":        "sets the network path of a sensor's scans",
	"DELETE /api/v1/proxy-pools/{id}":                        "removes a pool, which may be the default path",
	// Members.
	"DELETE /api/v1/organization/members/{member_id}/mfa":    "removes another member's second factor",
	"POST /api/v1/organization/members/{member_id}/offboard": "strips a member's access",
	"POST /api/v1/organization/members/{member_id}/erase":    "irreversibly anonymises a person",
	"DELETE /api/v1/me/account/":                             "deletes one's own account",
	// Revealing a stored secret.
	"POST /api/v1/credentials/{id}/reveal":                            "returns a leaked credential in clear text",
	"POST /api/v1/findings/{id}/evidence-items/{item_id}/reveal":      "returns a stored evidence secret in clear text",
	"POST /api/v1/findings/{id}/hidden-text/reveal":                   "returns a secret of a pentest write-up in clear text",
	"POST /api/v1/organization/settings/ai/masking/real-data":         "lets unmasked finding data leave for the organization's AI model",
	"POST /api/v1/organization/settings/ai/masking/real-data/secrets": "lets secret values leave for the organization's AI model",
	"POST /api/v1/organization/settings/ai/masking/evidence":          "lets what scanners recorded leave for the organization's AI model",
	"POST /api/v1/mcp-access/settings/finding-details":                "lets details and evidence of findings leave to connected AI applications",
	// Preparing the organization's own sign-in connection.
	"POST /api/v1/organization/settings/sso/drafts":                   "prepares who may sign in to the organization",
	"PUT /api/v1/organization/settings/sso/drafts/{draft_id}":         "changes a prepared sign-in connection",
	"DELETE /api/v1/organization/settings/sso/drafts/{draft_id}":      "discards a prepared sign-in connection",
	"POST /api/v1/organization/settings/sso/drafts/{draft_id}/tests":  "sends the stored client secret to the provider",
	"POST /api/v1/organization/settings/sso/drafts/{draft_id}/reject": "returns a prepared sign-in connection",
	// Long-lived credentials for the API.
	"POST /api/v1/api-keys/":                      "mints a personal API key that outlives the session",
	"POST /api/v1/service-accounts/{id}/api-keys": "mints a service-account API key that outlives the session",
	"POST /api/v1/scim-tokens/":                   "mints a SCIM token that creates and re-roles members",
	"POST /api/v1/scim-tokens/{id}/rotate":        "hands out a new SCIM token",
	// Trust between organizations, and support access grants.
	"POST /api/v1/organization/trusts/":                   "trusts another organization's members",
	"PATCH /api/v1/organization/trusts/{trust_id}":        "changes what a trusted organization's members may hold",
	"POST /api/v1/organization/trusts/{trust_id}/approve": "accepts a trust from another organization",
	"DELETE /api/v1/organization/trusts/{trust_id}":       "ends a trust",
	"POST /api/v1/organization/support-access/grants":     "lets a platform support administrator into the organization",
}

// stepUpProofInBody are the acts that carry their proof (a typed code) in the
// request body and check it themselves, so no step-up window stands in for it.
var stepUpProofInBody = []string{
	"POST /api/v1/organization/settings/sso/drafts/{draft_id}/turn-on",
	"POST /api/v1/organization/settings/sso/connections/{id}/disconnect",
}

// stepUpMovedToSensitive is every route that was critical before the
// decision and is sensitive now: off unless the organization turns the
// sensitive tier on, and still refused to an API key or an MCP token.
var stepUpMovedToSensitive = []string{
	// Access: invitations, created users, member, team and role changes.
	// Granting the administrator or owner role, or a privileged role, still asks
	// the critical tier in the service (RoleService.authorizeAdminPromotion,
	// authorizePrivilegedGrant, GroupService.requireOwnerStepUp,
	// TenantService.authorizeAdminPromotion).
	"POST /api/v1/tenants/{tenant}/invitations",
	"POST /api/v1/tenants/{tenant}/users",
	"PATCH /api/v1/tenants/{tenant}/members/{userId}",
	"POST /api/v1/roles/",
	"PUT /api/v1/roles/{roleId}",
	"DELETE /api/v1/roles/{roleId}",
	"POST /api/v1/roles/{roleId}/template/apply",
	"POST /api/v1/roles/{roleId}/members/bulk",
	"POST /api/v1/users/{userId}/roles/",
	"PUT /api/v1/users/{userId}/roles/",
	"POST /api/v1/groups/{groupId}/roles",
	"PUT /api/v1/groups/{groupId}/access",
	"POST /api/v1/groups/{groupId}/access/upgrade",
	// Integrations and their secrets.
	"POST /api/v1/integrations/",
	"POST /api/v1/integrations/notifications",
	"PUT /api/v1/integrations/{id}",
	"DELETE /api/v1/integrations/{id}",
	"POST /api/v1/integrations/{id}/enable",
	"POST /api/v1/integrations/{id}/disable",
	"POST /api/v1/integrations/{id}/disconnect",
	"PUT /api/v1/integrations/{id}/notification",
	"POST /api/v1/integrations/{id}/jira-webhook/secret/rotate",
	"PUT /api/v1/integrations/{id}/jira-webhook/secret",
	"PUT /api/v1/integrations/{id}/ticket-sync",
	"POST /api/v1/integrations/{id}/github-webhook/secret/rotate",
	"POST /api/v1/integrations/{id}/signing-secret/rotate",
	"POST /api/v1/integrations/edge-links",
	"POST /api/v1/integrations/edge-links/{id}/approve",
	"POST /api/v1/integrations/edge-links/{id}/revoke",
	// Sensors and enrollment tokens.
	"POST /api/v1/sensors/",
	"POST /api/v1/sensors/{id}/regenerate-key",
	"POST /api/v1/sensor-pairings/enrollment-tokens",
	// Secret store, tool source keys, content sources, storage config.
	"POST /api/v1/secret-store/",
	"PUT /api/v1/secret-store/{id}",
	"POST /api/v1/secret-store/{id}/rotate",
	"DELETE /api/v1/secret-store/{id}",
	"PUT /api/v1/tool-sources/{source}/key",
	"PATCH /api/v1/tool-sources/{source}",
	"DELETE /api/v1/tool-sources/{source}/key",
	"PUT /api/v1/content-sources/{id}/credential",
	"POST /api/v1/content-sources/{id}/webhook",
	"PATCH /api/v1/attachments/storage-config",
	// CI settings and trust configs, SCM connections.
	"PUT /api/v1/ci/settings",
	"POST /api/v1/ci/trust-configs",
	"PUT /api/v1/ci/trust-configs/{id}",
	"POST /api/v1/ci/trust-configs/{id}/allow",
	"POST /api/v1/ci/trust-configs/{id}/new-repositories/decisions",
	"POST /api/v1/ci/scm-apps/github/installations",
	"POST /api/v1/ci/scm-apps/gitlab-connections",
	// MCP consent and clients. A consent that grants full data access still asks
	// the critical tier in the service (mcpoauth.Service).
	"POST /api/v1/oauth/requests/{id}/approve",
	"POST /api/v1/oauth/requests/{id}/allow-publisher",
	"PUT /api/v1/mcp-access/settings/",
	"POST /api/v1/mcp-access/my-connections/{id}/person-reach",
	"DELETE /api/v1/mcp-access/my-connections/{id}/ask-first",
	"POST /api/v1/mcp-access/clients/",
	"DELETE /api/v1/mcp-access/clients/{id}",
	"POST /api/v1/mcp-access/requests/{id}/approve",
	// Scope and exclusion approvals, intrusive settings.
	"PUT /api/v1/scope/settings/intrusive",
	"POST /api/v1/scope/provider-addresses/keep",
	"POST /api/v1/scope/targets/{id}/approve",
	"PUT /api/v1/scope/exclusions/{id}/testing",
	"POST /api/v1/scope/exclusions/{id}/deactivate",
	"POST /api/v1/scope/exclusions/bulk/delete",
	"DELETE /api/v1/scope/exclusions/{id}",
	"POST /api/v1/easm/suggestions/networks/ours",
	// Scan, retest and exploration approvals, emergency run.
	"POST /api/v1/scan-approvals/{id}/approve",
	"POST /api/v1/scanner-templates/{id}/approve",
	"POST /api/v1/findings/{id}/retest-check/approve",
	"POST /api/v1/scans/{id}/emergency-run",
	"POST /api/v1/exploration/leads/approve",
	// Audit export, deleting a service account or a key, leaving an
	// organization.
	"GET /api/v1/audit-logs/export",
	"GET /api/v1/organization/access-reviews/{id}/export",
	"DELETE /api/v1/service-accounts/{id}",
	"DELETE /api/v1/service-accounts/{id}/api-keys/{key_id}",
	"DELETE /api/v1/api-keys/{id}",
	"POST /api/v1/organization/leave/",
	"POST /api/v1/me/memberships/{id}/leave",
}

func TestStepUp_CriticalTierIsExactlyTheCore(t *testing.T) {
	found := map[string]bool{}
	var extra []string
	for _, r := range parseRoutes(t) {
		if r.stepUpTier != "critical" {
			continue
		}
		key := r.method + " " + r.path
		found[key] = true
		if _, ok := stepUpCoreRoutes[key]; !ok {
			extra = append(extra, key+" ("+r.pos+")")
		}
	}
	sort.Strings(extra)
	if len(extra) > 0 {
		t.Errorf("routes mounted with requireStepUp() outside the critical core: use requireStepUpSensitive(), "+
			"or add them to stepUpCoreRoutes with the reason (a security decision):\n  %s", strings.Join(extra, "\n  "))
	}
	for key := range stepUpCoreRoutes {
		if !found[key] {
			t.Errorf("%s: in the critical core but not mounted with requireStepUp()", key)
		}
	}
}

func TestStepUp_ProofInBodyRoutes(t *testing.T) {
	tier := map[string]string{}
	for _, r := range parseRoutes(t) {
		tier[r.method+" "+r.path] = r.stepUpTier
	}
	for _, key := range stepUpProofInBody {
		if got, ok := tier[key]; !ok {
			t.Errorf("%s: not registered", key)
		} else if got != "" {
			t.Errorf("%s: carries its proof in the body, but is also behind the %q step-up window", key, got)
		}
	}
}

func TestStepUp_MovedRoutesAreSensitive(t *testing.T) {
	tier := map[string]string{}
	for _, r := range parseRoutes(t) {
		tier[r.method+" "+r.path] = r.stepUpTier
	}
	seen := map[string]bool{}
	for _, key := range stepUpMovedToSensitive {
		if seen[key] {
			t.Errorf("%s: listed twice", key)
		}
		seen[key] = true
		if _, core := stepUpCoreRoutes[key]; core {
			t.Errorf("%s: both core and moved", key)
		}
		got, ok := tier[key]
		switch {
		case !ok:
			t.Errorf("%s: route not found", key)
		case got != "sensitive":
			t.Errorf("%s: tier %q, want sensitive (requireStepUpSensitive())", key, got)
		}
	}
}
