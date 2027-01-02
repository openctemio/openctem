package routes

// Step-up re-authentication on the routes behind it
// (docs/architecture/step-up-reauth.md): every route of the critical core
// answers 403 STEP_UP_REQUIRED when the caller's session has not
// authenticated within the window, whatever the organization's policy;
// every other route follows the organization's sensitive rule (off without a
// saved policy); an API key is refused on all of them.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/internal/config"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/pentest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/jwt"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// alwaysSteppedUp is a step-up checker for route tests that are not about
// step-up: every session has just authenticated.
type alwaysSteppedUp struct{}

func (alwaysSteppedUp) RecentAuthAt(context.Context, string, string, string) (time.Time, error) {
	return time.Now(), nil
}

// steppedUpAt answers a fixed time for every session.
type steppedUpAt time.Time

func (s steppedUpAt) RecentAuthAt(context.Context, string, string, string) (time.Time, error) {
	return time.Time(s), nil
}

// withStepUpChecker sets the package checker for routes registered by this
// test (registration captures it) and restores it afterwards. It also clears
// the own-sign-in checker: a test that wired the whole router leaves a checker
// backed by its (by now closed) database in that package variable, and the
// account routes would answer 500 instead of the step-up refusal under test.
func withStepUpChecker(t *testing.T, c middleware.RecentAuthChecker) {
	t.Helper()
	saved, savedOwn, savedPolicies := stepUpChecker, ownSignInChecker, stepUpPolicies
	// No organization policy: the legacy one (a policy reader left by an
	// earlier Register in this process may point at a closed database).
	stepUpChecker, ownSignInChecker, stepUpPolicies = c, nil, nil
	t.Cleanup(func() { stepUpChecker, ownSignInChecker, stepUpPolicies = saved, savedOwn, savedPolicies })
}

type failingOwnSignIn struct{}

func (failingOwnSignIn) OwnSignInRequired(context.Context, string, string) (bool, error) {
	return false, errors.New("sql: database is closed")
}

// A checker left in the package variable by an earlier test must not change
// what the step-up route test sees (it flaked on shards where such a test ran first).
func TestStepUpRoutes_IgnoreLeakedOwnSignInChecker(t *testing.T) {
	saved := ownSignInChecker
	t.Cleanup(func() { ownSignInChecker = saved })
	ownSignInChecker = failingOwnSignIn{}
	TestStepUpRoutes_RequireRecentAuth(t)
}

// stubCISettings answers the CI settings routes so that reaching the handler
// is not mistaken for an unregistered route.
type stubCISettings struct{}

func (stubCISettings) GetSettings(context.Context, shared.ID) (cirunapp.Settings, error) {
	return cirunapp.Settings{}, nil
}

func (stubCISettings) UpdateSettings(_ context.Context, _ shared.ID, _ cirunapp.SettingsUpdate, _ cirunapp.Actor) (cirunapp.Settings, error) {
	return cirunapp.Settings{}, nil
}

// stubApprovalSettings wires the finding approval settings routes so that
// reaching the handler is not mistaken for an unregistered route.
type stubApprovalSettings struct{}

func (stubApprovalSettings) GetFindingApprovalSettings(context.Context, string) (*tenant.FindingApprovalSettings, error) {
	return &tenant.FindingApprovalSettings{}, nil
}

func (stubApprovalSettings) UpdateFindingApprovalSettings(_ context.Context, _ string, _ func(*tenant.FindingApprovalSettings) error,
	_ auditapp.AuditContext,
) (before, after *tenant.FindingApprovalSettings, err error) {
	return &tenant.FindingApprovalSettings{}, &tenant.FindingApprovalSettings{}, nil
}

// The routes behind step-up, by tier (owner decision 2026-12-12; the same
// lists, with the router's own path parameters, are pinned against the source
// by tests/unit/step_up_core_routes_test.go). The caller is an owner with
// every permission, so nothing but step-up can refuse it.

// stepUpCoreRoutes is the critical core: asked once per 10 minutes (or every
// time) whatever the organization's policy, never off.
var stepUpCoreRoutes = []string{
	// Deleting the organization; ownership.
	"DELETE /api/v1/tenants/acme",
	"POST /api/v1/organization/ownership-transfer",
	"POST /api/v1/organization/ownership-transfer/approve",
	"POST /api/v1/me/ownership-invitations/{id}/accept",
	"PATCH /api/v1/tenants/acme/settings/security",
	"POST /api/v1/tenants/acme/settings/sso/changes/{id}/approve",
	"PUT /api/v1/organization/settings/domains/{id}/signup-policy",
	"PUT /api/v1/scim-tokens/group-mappings",
	// Turning off the rules that ask a second person.
	"PATCH /api/v1/organization/settings/second-person",
	// Members.
	"DELETE /api/v1/organization/members/{id}/mfa",
	"POST /api/v1/organization/members/{id}/offboard",
	"POST /api/v1/organization/members/{id}/erase",
	"DELETE /api/v1/me/account",
	// Revealing a stored secret.
	"POST /api/v1/credentials/{id}/reveal",
	"POST /api/v1/findings/{id}/evidence-items/{id}/reveal",
	"POST /api/v1/findings/{id}/hidden-text/reveal",
	"POST /api/v1/pentest/campaigns/{id}/secrets/{id}/reveal",
	// Sending real data, and secret values, to the organization's AI model.
	"POST /api/v1/organization/settings/ai/masking/real-data",
	"POST /api/v1/organization/settings/ai/masking/real-data/secrets",
	"POST /api/v1/organization/settings/ai/masking/evidence",
	"POST /api/v1/mcp-access/settings/finding-details",
	// Long-lived credentials for the API.
	"POST /api/v1/api-keys",
	"POST /api/v1/service-accounts/{id}/api-keys",
	"POST /api/v1/scim-tokens",
	"POST /api/v1/scim-tokens/{id}/rotate",
	// Trust between organizations, and support access grants.
	"POST /api/v1/organization/trusts",
	"PATCH /api/v1/organization/trusts/{id}",
	"POST /api/v1/organization/trusts/{id}/approve",
	"DELETE /api/v1/organization/trusts/{id}",
	"POST /api/v1/organization/support-access/grants",
}

// stepUpMovedRoutes were critical before the decision and are sensitive now:
// no proof asked while the organization has no saved policy (or keeps the
// sensitive tier off), the sensitive rule once it sets one, and an API key
// is always refused.
var stepUpMovedRoutes = []string{
	// Access: invitations, created users, member, team and role changes.
	// Granting the administrator or owner role, or a privileged role, still asks
	// the critical tier in the service (RoleService.authorizeAdminPromotion,
	// authorizePrivilegedGrant, GroupService.requireOwnerStepUp,
	// TenantService.authorizeAdminPromotion).
	"POST /api/v1/tenants/acme/invitations",
	"POST /api/v1/tenants/acme/users",
	"PATCH /api/v1/tenants/acme/members/{id}",
	"POST /api/v1/tenants/acme/members/{id}/reactivate",
	"POST /api/v1/roles",
	"PUT /api/v1/roles/{id}",
	"DELETE /api/v1/roles/{id}",
	"POST /api/v1/roles/{id}/template/apply",
	"POST /api/v1/roles/{id}/members/bulk",
	"POST /api/v1/users/{id}/roles",
	"PUT /api/v1/users/{id}/roles",
	"POST /api/v1/groups/{id}/roles",
	"PUT /api/v1/groups/{id}/access",
	"POST /api/v1/groups/{id}/access/upgrade",
	// Integrations and their secrets.
	"POST /api/v1/integrations",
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
	"POST /api/v1/integrations/{id}/coverage/reactivate",
	"POST /api/v1/integrations/{id}/scope/approve",
	"POST /api/v1/integrations/edge-links",
	"POST /api/v1/integrations/edge-links/{id}/approve",
	"POST /api/v1/integrations/edge-links/{id}/revoke",
	// Sensors and enrollment tokens.
	"POST /api/v1/sensors",
	"POST /api/v1/sensors/{id}/regenerate-key",
	"POST /api/v1/sensor-pairings/enrollment-tokens",
	// Secret store, tool source keys, content sources, storage config.
	"POST /api/v1/secret-store",
	"PUT /api/v1/secret-store/{id}",
	"POST /api/v1/secret-store/{id}/rotate",
	"DELETE /api/v1/secret-store/{id}",
	"PUT /api/v1/tool-sources/{id}/key",
	"PATCH /api/v1/tool-sources/{id}",
	"DELETE /api/v1/tool-sources/{id}/key",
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
	"PUT /api/v1/mcp-access/settings",
	"POST /api/v1/mcp-access/clients",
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
	"DELETE /api/v1/service-accounts/{id}/api-keys/{id}",
	"DELETE /api/v1/api-keys/{id}",
	"POST /api/v1/organization/leave",
	"POST /api/v1/me/memberships/{id}/leave",
	// Pentest: deleting a campaign test credential.
	"DELETE /api/v1/pentest/campaigns/{id}/secrets/{id}",
}

// stepUpSensitiveRoutes were sensitive before the decision and stay so.
var stepUpSensitiveRoutes = []string{
	// Risk scoring settings decide every asset's risk band and, with the
	// ownership floor, finding priorities (docs/architecture/scoring-versions.md).
	"PATCH /api/v1/tenants/acme/settings/risk-scoring",
	// Module toggles change what the organization runs and exposes.
	"PATCH /api/v1/tenants/acme/settings/modules",
	"POST /api/v1/tenants/acme/settings/modules/reset",
	"POST /api/v1/tenants/acme/settings/modules/presets/vm/apply",
	// Turning AI triage on lets finding content go to the AI provider.
	"PUT /api/v1/organization/settings/ai",
	// The AI masking policy decides what of a finding a model sees unmasked.
	"PUT /api/v1/organization/settings/ai/masking",
	"POST /api/v1/ci/gate-overrides",
	// A published ticket mapping decides what leaves for the tracker.
	"POST /api/v1/integrations/ticket-mappings/{id}/publish",
	"POST /api/v1/integrations/ticket-mappings/{id}/dry-run",
	// Deleting a profile sends the destination back to the built-in fields.
	"DELETE /api/v1/integrations/ticket-mappings/{id}",
	// Deleting an import mapping breaks every upload and CI job that names it.
	"DELETE /api/v1/import-mappings/{id}",
	"PUT /api/v1/scope/settings",
	// Scan approval governance (RFC-073): loosening it is the guarded direction.
	"PUT /api/v1/organization/settings/scan-governance/mode",
	"PUT /api/v1/organization/settings/scan-governance/rules",
	// Bug-bounty programs (RFC-065): the attestation that puts a
	// program's entries into effect.
	"POST /api/v1/programs",
	"PUT /api/v1/programs/{id}/scope",
	"POST /api/v1/programs/{id}/reactivate",
	"PUT /api/v1/programs/{id}/source",
	"POST /api/v1/programs/{id}/pending/apply",
	// Widening who receives a private program's events (RFC-065 §15.4).
	"PUT /api/v1/programs/{id}/notification-channels/{id}",
	"PUT /api/v1/programs/{id}/org-channels",
	// A published finding lifecycle decides which status moves need what
	// (RFC-110); renaming or archiving a scheme and archiving a sub-status
	// change what the organization's moves mean as much as publishing does.
	"POST /api/v1/lifecycles/{id}/versions/1/publish",
	"PATCH /api/v1/lifecycles/{id}",
	"DELETE /api/v1/lifecycles/{id}",
	"DELETE /api/v1/lifecycle-sub-statuses/{id}",
	// A priority rule re-classes findings across the tenant, down to the
	// platform floors (docs/architecture/priority-explainability.md).
	"POST /api/v1/priority-rules",
	"PUT /api/v1/priority-rules/{id}",
	"DELETE /api/v1/priority-rules/{id}",
	// Decisions that close risk (research 225 S2): approving a false-positive
	// or acceptance request (single and group), approving a severity change,
	// deleting a finding, and a bulk move to a closing status. Reject and
	// cancel stay without it.
	"POST /api/v1/approvals/{id}/approve",
	"POST /api/v1/approvals/batches/{id}/approve",
	"POST /api/v1/findings/{id}/severity-requests/{id}/approve",
	"DELETE /api/v1/findings/{id}",
	"POST /api/v1/findings/bulk/status",
	"POST /api/v1/findings/bulk/by-filter/status",
	// The finding approval settings: lowering the false-positive or risk
	// acceptance level lets one person close risk.
	"PATCH /api/v1/organization/settings/finding-approvals",
	// Removing a sensor and its history cannot be undone. Revoking it stays
	// without step-up: it only narrows access and is the fast path in an
	// incident.
	"DELETE /api/v1/sensors/{id}",
}

// allStepUpRoutes is every route behind a step-up gate.
func allStepUpRoutes() []string {
	out := append([]string{}, stepUpCoreRoutes...)
	out = append(out, stepUpMovedRoutes...)
	return append(out, stepUpSensitiveRoutes...)
}

// easmDecisionsStub mounts the EASM decision routes; a call reaching it
// panics on the nil interface (the handler ran).
type easmDecisionsStub struct{ handler.EASMAddressDecider }

// leadCampaignRoles answers every campaign as existing with the caller as its
// lead, so the campaign-scoped routes reach their own gates.
type leadCampaignRoles struct{}

func (leadCampaignRoles) GetUserRole(context.Context, string, string, string) (pentest.CampaignRole, error) {
	return pentest.CampaignRoleLead, nil
}
func (leadCampaignRoles) CampaignExists(context.Context, string, string) (bool, error) {
	return true, nil
}

// stepUpRouteHarness serves every route behind step-up to an owner with
// every permission, so nothing but step-up can refuse a request.
type stepUpRouteHarness struct {
	tenantID string
	token    string
	jwtAuth  Middleware
	setUser  Middleware
}

func newStepUpRouteHarness(t *testing.T) (*stepUpRouteHarness, *tenant.Tenant, *tenant.Membership) {
	t.Helper()
	tn, err := tenant.NewTenant("Acme", "acme", shared.NewID().String())
	if err != nil {
		t.Fatal(err)
	}
	u, err := userdom.NewProvisionedLocalUser("owner@acme.test", "Owner")
	if err != nil {
		t.Fatal(err)
	}
	userID := u.ID()
	m, err := tenant.NewMembership(userID, tn.ID(), tenant.RoleOwner, nil)
	if err != nil {
		t.Fatal(err)
	}
	gen := jwt.NewGenerator(jwt.TokenConfig{Secret: "step-up-route-test-secret-0123456789abcdef", Issuer: "test",
		AccessTokenDuration: time.Hour, RefreshTokenDuration: time.Hour})
	tok, err := gen.GenerateTenantScopedAccessToken(userID.String(), "owner@acme.test", "Owner", shared.NewID().String(),
		jwt.TenantMembership{TenantID: tn.ID().String(), TenantSlug: "acme", Role: "owner"}, true, 0, "password")
	if err != nil {
		t.Fatal(err)
	}
	h := &stepUpRouteHarness{
		tenantID: tn.ID().String(),
		token:    tok.AccessToken,
		jwtAuth:  middleware.UnifiedAuth(middleware.UnifiedAuthConfig{Provider: config.AuthProviderLocal, LocalValidator: gen}),
		setUser: func(next http.Handler) http.Handler { // the tenant chain's user lookup
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), middleware.LocalUserKey, u)))
			})
		},
	}
	return h, tn, m
}

// asAPIKey marks the request as made with an API key, after the session
// token authenticated it: the step-up gates must refuse it whatever the rule.
func asAPIKey(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), middleware.APIKeyIDKey, "k1")))
	})
}

// mux registers every route under test with auth as the authentication
// middleware. The package middlewares that need a database are cleared.
func (h *stepUpRouteHarness) mux(t *testing.T, auth Middleware, tn *tenant.Tenant, m *tenant.Membership) http.Handler {
	t.Helper()
	saved := []Middleware{csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware,
		permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware}
	t.Cleanup(func() {
		csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware = saved[0], saved[1], saved[2]
		permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware = saved[3], saved[4], saved[5]
	})
	csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware = nil, nil, nil
	permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware = nil, nil, nil

	router := infrahttp.NewChiRouter()
	registerAPIKeyRoutes(router, &handler.APIKeyHandler{}, auth, nil)
	registerSCIMRoutes(router, nil, &handler.SCIMTokenHandler{}, nil, auth, nil)
	registerAuditRoutes(router, &handler.AuditHandler{}, auth, nil)
	registerAccessReviewRoutes(router, &handler.AccessReviewHandler{}, auth, nil)
	ciAdmin := &handler.CIAdminHandler{}
	ciAdmin.SetSettingsService(stubCISettings{})
	registerCIRoutes(router, ciAdmin, nil, auth, nil, chain(), nil, logger.NewNop())
	registerSCMAppRoutes(router, &handler.SCMAppHandler{}, auth, nil, chain(), logger.NewNop())
	registerTenantRoutes(router, &handler.TenantHandler{}, chain(auth, h.setUser), nil, routeTenantRepo{t: tn}, routeMembers{m: m}, nil, &handler.SSOChangeHandler{})
	registerOrganizationMemberRoutes(router, &handler.LocalAuthHandler{}, &handler.TenantHandler{}, auth, nil)
	registerOrganizationTrustRoutes(router, &handler.OrgTrustHandler{}, auth, nil)
	registerOrganizationSupportAccessRoutes(router, &handler.SupportAccessHandler{}, auth, nil)
	registerAISettingsRoutes(router, &handler.AISettingsHandler{}, &handler.AIMaskingHandler{}, auth, nil)
	registerSecondPersonRoutes(router, &handler.TenantHandler{}, auth, nil)
	registerUserRoutes(router, &handler.UserHandler{}, nil, auth, nil, config.AuthProviderLocal)
	registerIdentityLinkRoutes(router, &handler.OAuthHandler{}, auth, nil)
	ticketMapping := &handler.TicketMappingHandler{}
	ticketMapping.SetTicketSync(&postgres.TicketingSyncSettingsRepository{}, &postgres.JiraChangeRepository{})
	registerIntegrationRoutes(router, &handler.IntegrationHandler{}, nil, nil, auth, nil, chain(), nil, nil, ticketMapping, &handler.EdgeLinkHandler{})
	registerAttachmentRoutes(router, &handler.AttachmentHandler{}, auth, nil)
	registerImportMappingRoutes(router, &handler.ImportMappingHandler{}, auth, nil)
	registerScopeRoutes(router, &handler.ScopeHandler{}, auth, nil, chain())
	registerEASMRoutes(router, (&handler.EASMHandler{}).SetAddressDecisions(easmDecisionsStub{}), auth, nil, chain())
	registerProgramRoutes(router, &handler.BountyProgramHandler{}, auth, nil, chain())
	registerScannerTemplateRoutes(router, &handler.ScannerTemplateHandler{}, auth, nil, chain())
	vulnH := &handler.VulnerabilityHandler{}
	vulnH.SetFindingApprovalSettings(stubApprovalSettings{})
	registerVulnerabilityRoutes(router, vulnH, nil, nil, nil, auth, nil)
	registerFindingRetestCheckRoutes(router, &handler.FindingRetestCheckHandler{}, auth, nil)
	registerFindingEvidenceItemRoutes(router, &handler.FindingEvidenceItemsHandler{}, auth, nil, logger.NewNop())
	registerSensorManagementRoutes(router, &handler.SensorHandler{}, nil, nil, auth, nil)
	registerSensorPairingRoutes(router, &handler.SensorPairingHandler{}, auth, nil, logger.NewNop())
	registerCredentialRoutes(router, &handler.CredentialImportHandler{}, auth, nil, chain())
	registerFindingLifecycleRoutes(router, &handler.FindingLifecycleHandler{}, auth, nil)
	registerScanGovernanceRoutes(router, &handler.ScanGovernanceHandler{}, auth, nil)
	registerSecretStoreRoutes(router, &handler.SecretStoreHandler{}, auth, nil)
	registerToolSourceRoutes(router, &handler.ToolSourceHandler{}, auth, nil)
	registerContentSourceRoutes(router, &handler.ContentSourceHandler{}, auth, nil, chain())
	registerPriorityRuleRoutes(router, &handler.PriorityRuleHandler{}, auth, nil, chain())
	scanH := &handler.ScanHandler{}
	scanH.SetApprovals(&handler.ScanApprovalHandler{})
	registerScanRoutes(router, scanH, auth, nil, nil)
	registerServiceAccountRoutes(router, &handler.ServiceAccountHandler{}, auth, nil)
	registerRoleRoutes(router, &handler.RoleHandler{}, auth, nil)
	registerGroupRoutes(router, &handler.GroupHandler{}, auth, nil)
	registerScanApprovalRoutes(router, &handler.ScanApprovalHandler{}, auth, nil)
	registerExplorationLeadRoutes(router, &handler.ExplorationLeadHandler{}, auth, nil)
	registerMCPOAuthRoutes(router, &handler.MCPOAuthHandler{}, nil, auth, nil)
	registerMCPSettingsRoutes(router, &handler.MCPSettingsHandler{}, auth, nil)
	registerMCPClientRoutes(router, &handler.MCPClientsHandler{}, auth, nil)
	registerPentestRoutes(router, &handler.PentestHandler{}, nil, auth, nil, leadCampaignRoles{}, chain())
	return router.(interface{ Handler() http.Handler }).Handler()
}

// call sends route to mux with the harness token and returns the status and
// the error code; reachedHandler when the handler ran (a zero handler panics
// on its nil service).
func (h *stepUpRouteHarness) call(mux http.Handler, route string) (code int, errCode string) {
	method, path, _ := strings.Cut(route, " ")
	path = strings.ReplaceAll(path, "{id}", shared.NewID().String())
	var body string
	code, body = func() (code int, body string) {
		defer func() {
			if recover() != nil {
				code = reachedHandler
			}
		}()
		req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer "+h.token)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}()
	var e struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal([]byte(body), &e)
	return code, e.Code
}

// checkStepUpRoutes asks every route and compares the answer with want: ""
// means step-up did not refuse it (the handler ran or answered for itself).
func checkStepUpRoutes(t *testing.T, h *stepUpRouteHarness, mux http.Handler, routes []string, want string) {
	t.Helper()
	for _, route := range routes {
		code, errCode := h.call(mux, route)
		if (code == http.StatusNotFound || code == http.StatusMethodNotAllowed) && errCode == "" {
			t.Errorf("%s: %d from the router (route not registered)", route, code)
			continue
		}
		if want == "" {
			if code == http.StatusForbidden && strings.HasPrefix(errCode, "STEP_UP") {
				t.Errorf("%s: refused with %s", route, errCode)
			}
			continue
		}
		if code != http.StatusForbidden || errCode != want {
			t.Errorf("%s: got %d %q, want 403 %s", route, code, errCode, want)
		}
	}
}

// The critical core asks whatever the organization's policy: outside the
// 10-minute window it refuses, inside it passes, without a checker it fails
// closed.
func TestStepUpRoutes_RequireRecentAuth(t *testing.T) {
	h, tn, m := newStepUpRouteHarness(t)
	for _, tc := range []struct {
		name     string
		checker  middleware.RecentAuthChecker
		policies middleware.StepUpPolicyProvider
		want     string // "" = reaches the handler
	}{
		{"no saved policy, outside the window", steppedUpAt(time.Now().Add(-11 * time.Minute)), nil, string(middleware.CodeStepUpRequired)},
		{"sensitive off, outside the window", steppedUpAt(time.Now().Add(-11 * time.Minute)), routePolicies{p: stepup.DefaultPolicy()}, string(middleware.CodeStepUpRequired)},
		{"inside the window", steppedUpAt(time.Now().Add(-9 * time.Minute)), nil, ""},
		{"no checker wired", nil, nil, string(middleware.CodeStepUpUnavailable)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withStepUpChecker(t, tc.checker)
			stepUpPolicies = tc.policies // restored by withStepUpChecker
			checkStepUpRoutes(t, h, h.mux(t, chain(h.jwtAuth), tn, m), stepUpCoreRoutes, tc.want)
		})
	}
}

// Every route outside the core (moved by the owner decision of 2026-12-12,
// or sensitive before it) follows the organization's sensitive rule: no
// proof asked without a saved policy or with the tier off, a proof inside
// the window once the organization sets one, and an API key refused
// whatever the rule.
func TestStepUpRoutes_SensitiveFollowsThePolicy(t *testing.T) {
	h, tn, m := newStepUpRouteHarness(t)
	stale := steppedUpAt(time.Now().Add(-2 * time.Hour))
	withWindow := stepup.DefaultPolicy()
	withWindow.Sensitive = stepup.Rule{Mode: stepup.ModeWindow, Window: stepup.Window1h}
	routes := append(append([]string{}, stepUpMovedRoutes...), stepUpSensitiveRoutes...)
	for _, tc := range []struct {
		name     string
		checker  middleware.RecentAuthChecker
		policies middleware.StepUpPolicyProvider
		apiKey   bool
		want     string
	}{
		{"no saved policy: not asked", stale, nil, false, ""},
		{"sensitive off: not asked", stale, routePolicies{p: stepup.DefaultPolicy()}, false, ""},
		{"sensitive once per hour, outside the window", stale, routePolicies{p: withWindow}, false, string(middleware.CodeStepUpRequired)},
		{"sensitive once per hour, inside the window", steppedUpAt(time.Now().Add(-50 * time.Minute)), routePolicies{p: withWindow}, false, ""},
		{"API key, no saved policy", alwaysSteppedUp{}, nil, true, string(middleware.CodeStepUpUnavailable)},
		{"API key, sensitive off", alwaysSteppedUp{}, routePolicies{p: stepup.DefaultPolicy()}, true, string(middleware.CodeStepUpUnavailable)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withStepUpChecker(t, tc.checker)
			stepUpPolicies = tc.policies // restored by withStepUpChecker
			auth := chain(h.jwtAuth)
			if tc.apiKey {
				auth = chain(h.jwtAuth, asAPIKey)
			}
			checkStepUpRoutes(t, h, h.mux(t, auth, tn, m), routes, tc.want)
		})
	}
}

// An API key is refused on the core too.
func TestStepUpRoutes_CoreRefusesAPIKey(t *testing.T) {
	h, tn, m := newStepUpRouteHarness(t)
	withStepUpChecker(t, alwaysSteppedUp{})
	checkStepUpRoutes(t, h, h.mux(t, chain(h.jwtAuth, asAPIKey), tn, m), stepUpCoreRoutes, string(middleware.CodeStepUpUnavailable))
}

// linkProofRoutes change how the account is signed into. They are not behind
// the step-up window on purpose: each needs a code or password typed for that
// request, checked by the service (auth/link_proof.go), so an open window or
// a fresh sign-in must not be what lets them through, and a closed window
// must not ask for a second, separate proof first.
var linkProofRoutes = []string{
	"POST /api/v1/me/sign-in-method-links/google/start",
	"DELETE /api/v1/me/sign-in-methods/{id}",
	"POST /api/v1/me/pending-sign-in-link/complete",
}

func TestLinkProofRoutes_NotBehindStepUpWindow(t *testing.T) {
	saved := csrfProtectionMiddleware
	t.Cleanup(func() { csrfProtectionMiddleware = saved })
	csrfProtectionMiddleware = nil
	withStepUpChecker(t, steppedUpAt(time.Now().Add(-time.Hour)))
	gen := jwt.NewGenerator(jwt.TokenConfig{Secret: "step-up-route-test-secret-0123456789abcdef", Issuer: "test",
		AccessTokenDuration: time.Hour, RefreshTokenDuration: time.Hour})
	tok, err := gen.GenerateTenantScopedAccessToken(shared.NewID().String(), "p@acme.test", "P", shared.NewID().String(),
		jwt.TenantMembership{TenantID: shared.NewID().String(), TenantSlug: "acme", Role: "member"}, false, 0, "password")
	if err != nil {
		t.Fatal(err)
	}
	auth := middleware.UnifiedAuth(middleware.UnifiedAuthConfig{Provider: config.AuthProviderLocal, LocalValidator: gen})
	router := infrahttp.NewChiRouter()
	registerIdentityLinkRoutes(router, &handler.OAuthHandler{}, auth, nil)
	mux := router.(interface{ Handler() http.Handler }).Handler()
	for _, route := range linkProofRoutes {
		method, path, _ := strings.Cut(route, " ")
		path = strings.ReplaceAll(path, "{id}", shared.NewID().String())
		code, body := func() (code int, body string) {
			defer func() {
				if recover() != nil {
					code = reachedHandler
				}
			}()
			req := httptest.NewRequest(method, path, strings.NewReader("{}"))
			req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			return rec.Code, rec.Body.String()
		}()
		if code == http.StatusNotFound || code == http.StatusMethodNotAllowed {
			t.Errorf("%s: %d from the router (route not registered)", route, code)
		}
		if strings.Contains(body, "STEP_UP") {
			t.Errorf("%s: answered %d %s; the proof is checked by the service, not the window", route, code, body)
		}
	}
}

func chain(mws ...Middleware) Middleware {
	return func(next http.Handler) http.Handler {
		for i := len(mws) - 1; i >= 0; i-- {
			next = mws[i](next)
		}
		return next
	}
}

// The bulk status move needs step-up only when it closes findings; reject and
// cancel of an approval never need it. The organization here asks the
// sensitive tier (off without a saved policy).
func TestFindingDecisionStepUp_BulkAndRejectCancel(t *testing.T) {
	stale := steppedUpAt(time.Now().Add(-11 * time.Minute))
	call := func(t *testing.T, checker middleware.RecentAuthChecker, body string) (code int, reached bool) {
		t.Helper()
		withStepUpChecker(t, checker)
		withSensitiveOn()
		h := requireStepUpWhenClosing()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reached = true
			b := make([]byte, len(body))
			n, _ := r.Body.Read(b)
			if string(b[:n]) != body {
				t.Errorf("body not restored: %q", b[:n])
			}
			w.WriteHeader(http.StatusOK)
		}))
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		req = req.WithContext(context.WithValue(context.WithValue(req.Context(), middleware.UserIDKey, "u1"), middleware.SessionIDKey, "s1"))
		req = req.WithContext(context.WithValue(req.Context(), middleware.TenantIDKey, "t1"))
		h.ServeHTTP(rec, req)
		return rec.Code, reached
	}
	if _, reached := call(t, stale, `{"status":"in_progress"}`); !reached {
		t.Error("an open-state bulk move must not need step-up")
	}
	// The service lower-cases and trims the status, and the handler's decoder
	// stops after the first JSON value: neither spelling may skip the gate.
	for _, body := range []string{`{"status":"RESOLVED"}`, `{"status":" resolved "}`, `{"status":"resolved"} trailing`,
		`{"status":"in_progress"`, `{"status":5}`, `{"status":"no_such_status"}`} {
		if code, reached := call(t, stale, body); reached || code != http.StatusForbidden {
			t.Errorf("bulk body %s with a stale session: got %d reached=%v, want 403", body, code, reached)
		}
	}
	if _, reached := call(t, stale, `{"status":" In_Progress "}`); !reached {
		t.Error("an open-state bulk move in any spelling must not need step-up")
	}
	for _, st := range []string{"resolved", "false_positive", "accepted", ""} {
		code, reached := call(t, stale, `{"status":"`+st+`"}`)
		if reached || code != http.StatusForbidden {
			t.Errorf("bulk to %q with a stale session: got %d reached=%v, want 403", st, code, reached)
		}
		if _, reached := call(t, alwaysSteppedUp{}, `{"status":"`+st+`"}`); !reached {
			t.Errorf("bulk to %q with a fresh session must reach the handler", st)
		}
	}
	// One finding is a routine close; two or more are a bulk close.
	if _, reached := call(t, stale, `{"status":"resolved","finding_ids":["f1"]}`); !reached {
		t.Error("closing one finding is routine and must not need step-up when routine is off")
	}
	for _, body := range []string{`{"status":"resolved","finding_ids":["f1","f2"]}`, `{"status":"false_positive","finding_ids":["f1","f2"]}`,
		`{"status":"resolved","finding_ids":[]}`, `{"status":"bogus","finding_ids":["f1"]}`} {
		if code, reached := call(t, stale, body); reached || code != http.StatusForbidden {
			t.Errorf("%s with a stale session: got %d reached=%v, want 403", body, code, reached)
		}
	}
	for _, route := range allStepUpRoutes() {
		if strings.HasSuffix(route, "/reject") || strings.HasSuffix(route, "/cancel") {
			if strings.Contains(route, "/approvals") || strings.Contains(route, "severity-requests") {
				t.Errorf("%s must not require step-up", route)
			}
		}
	}
}

// Ready to close: confirming several proposals needs step-up (sensitive, on
// here); one confirm is routine; a dismissal never asks. A body the gate
// cannot read is gated.
func TestClosureDecisionStepUp_EveryConfirm(t *testing.T) {
	stale := steppedUpAt(time.Now().Add(-11 * time.Minute))
	call := func(t *testing.T, checker middleware.RecentAuthChecker, body string) (code int, reached bool) {
		t.Helper()
		withStepUpChecker(t, checker)
		withSensitiveOn()
		h := requireStepUpWhenConfirming()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reached = true
			b := make([]byte, len(body))
			n, _ := r.Body.Read(b)
			if string(b[:n]) != body {
				t.Errorf("body not restored: %q", b[:n])
			}
			w.WriteHeader(http.StatusOK)
		}))
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		req = req.WithContext(context.WithValue(context.WithValue(req.Context(), middleware.UserIDKey, "u1"), middleware.SessionIDKey, "s1"))
		req = req.WithContext(context.WithValue(req.Context(), middleware.TenantIDKey, "t1"))
		h.ServeHTTP(rec, req)
		return rec.Code, reached
	}
	for _, body := range []string{`{"decision":"dismiss","proposal_ids":["a"],"reason":"wrong_asset"}`, `{"decision":"dismiss","proposal_ids":["a","b"],"reason":"wrong_asset"}`} {
		if _, reached := call(t, stale, body); !reached {
			t.Errorf("%s must not need step-up", body)
		}
	}
	// One confirm closes one finding: a routine action, off unless the
	// organization turned routine on (routine off here).
	if _, reached := call(t, stale, `{"decision":"confirm","proposal_ids":["a"]}`); !reached {
		t.Error("a single confirm is routine and must not need step-up when routine is off")
	}
	for _, body := range []string{`{"decision":"confirm","proposal_ids":["a","b"]}`, `{"decision":"CONFIRM","proposal_ids":["a"]}`,
		`{"decision":"confirm","proposal_ids":["a"]`, `{"decision":5}`, `{"proposal_ids":["a"],"proposal_ids":["a","b"],"decision":"confirm"}`} {
		if code, reached := call(t, stale, body); reached || code != http.StatusForbidden {
			t.Errorf("%s with a stale session: got %d reached=%v, want 403", body, code, reached)
		}
	}
	if _, reached := call(t, alwaysSteppedUp{}, `{"decision":"confirm","proposal_ids":["a"]}`); !reached {
		t.Error("a bulk confirm with a fresh session must reach the handler")
	}
}

// routePolicies is a fixed re-verification policy for every organization.
type routePolicies struct{ p stepup.Policy }

func (r routePolicies) StepUpPolicy(context.Context, string) (stepup.Policy, error) { return r.p, nil }

// withSensitiveOn gives every organization a saved policy that asks the
// sensitive tier once per 10 minutes, for tests of a sensitive gate (off
// without a saved policy). Call it after withStepUpChecker, which restores
// the package value; the request needs an organization (TenantIDKey).
func withSensitiveOn() {
	stepUpPolicies = sensitiveOnPolicies()
}

// sensitiveOnPolicies is a policy provider for which every organization asks
// the sensitive tier once per 10 minutes (the critical core as by default).
func sensitiveOnPolicies() routePolicies {
	p := stepup.DefaultPolicy()
	p.Sensitive = stepup.Rule{Mode: stepup.ModeWindow, Window: stepup.Window10m}
	return routePolicies{p: p}
}

// One finding's status change follows the organization's routine rule: no
// proof when routine is off (the default), a recent proof when it is on.
// Moves between open states never ask.
func TestFindingStatusRoutineStepUp(t *testing.T) {
	stale := steppedUpAt(time.Now().Add(-2 * time.Hour))
	call := func(t *testing.T, routine stepup.Rule, body string) (code int, reached bool) {
		t.Helper()
		withStepUpChecker(t, stale)
		p := stepup.DefaultPolicy()
		p.Routine = routine
		stepUpPolicies = routePolicies{p: p} // restored by withStepUpChecker
		h := requireStepUpWhenClosingOne()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reached = true
			w.WriteHeader(http.StatusOK)
		}))
		rec := httptest.NewRecorder()
		ctx := context.WithValue(context.WithValue(context.Background(), middleware.UserIDKey, "u1"), middleware.SessionIDKey, "s1")
		ctx = context.WithValue(ctx, middleware.TenantIDKey, shared.NewID().String())
		h.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodPatch, "/", strings.NewReader(body)))
		return rec.Code, reached
	}
	off := stepup.Rule{Mode: stepup.ModeOff}
	on := stepup.Rule{Mode: stepup.ModeWindow, Window: stepup.Window1h}
	if _, reached := call(t, off, `{"status":"resolved"}`); !reached {
		t.Error("routine off: closing one finding needs no proof")
	}
	if code, reached := call(t, on, `{"status":"resolved"}`); reached || code != http.StatusForbidden {
		t.Errorf("routine on with a stale proof: got %d reached=%v, want 403", code, reached)
	}
	if _, reached := call(t, on, `{"status":"in_progress"}`); !reached {
		t.Error("an open-state move never asks")
	}
}
