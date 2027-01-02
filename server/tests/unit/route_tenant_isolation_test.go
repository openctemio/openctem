package unit

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The tenant-isolation registry: every route with a path id says how it keeps
// one organization's id from reaching another organization's row. The route
// coverage gate (route_authz_coverage_test.go) asks who may call a route; the
// data-scope registry (route_scope_classification_test.go) asks which of the
// caller's own assets it may reach; this one asks the cross-organization
// question: an id of organization A, sent with a token of organization B,
// answers as an unknown id (404, or "not found" per item) and changes nothing.
//
// Two levels, so that a new route cannot ship without deciding:
//
//  1. tenantIsolationRegistry names, per path prefix, the mechanism (kind):
//
//     - tested: cross-organization negative tests exist and are named. They
//     run the real router, services and a migrated database with a token of
//     B and the ids of A (server/internal/server/xorg_*_db_test.go), compare
//     B's answer with the answer for an unknown id and prove A's rows did not
//     change. The listed tests must exist.
//     - sql: declared. The tenant comes from the authenticated context and
//     every by-id statement of the store behind the route carries a tenant
//     predicate (tools/lint/tenantsql, decision D-11). Not yet exercised by a
//     cross-organization test; the log lists these prefixes as the burn-down.
//     - none: not organization data (platform realm, sensor protocol, global
//     catalog, the caller's own account, a token that carries the tenant).
//     The note says which.
//
//  2. tenantIsolationBaseline (testdata/tenant_isolation_baseline.txt) is the
//     list of id routes that existed when this guard was added; they inherit
//     their prefix's declaration. The list only shrinks (a removed route must
//     leave it). A route that is NOT in it needs its own entry in
//     tenantIsolationRoutes with a cross-organization test (test: TestName,
//     which must exist) or a stated scope (scope: why an id alone is safe).
//
// isolationFile is named in every failure so whoever added a route knows what
// to edit.
const isolationFile = "server/tests/unit/route_tenant_isolation_test.go"

type isolationKind string

const (
	isoTested isolationKind = "tested"
	isoSQL    isolationKind = "sql"
	isoNone   isolationKind = "none"
)

type isolationDecl struct {
	kind  isolationKind
	tests []string // isoTested: the cross-organization tests that exist
	note  string   // how the tenant is enforced, or why the route is not tenant data
}

const sqlHow = "tenant from the token chain; by-id statements of the store carry a tenant predicate (tenantsql, D-11)"

var tenantIsolationRegistry = map[string]isolationDecl{ //nolint:gochecknoglobals // registry
	// --- tested: the real router, a token of B, the ids of A ------------------------
	"/api/v1/findings": {isoTested, []string{"TestCrossOrg_Matrix_Detail", "TestCrossOrg_Matrix_Bulk", "TestCrossOrg_Matrix_FindingBulkByFilter",
		"TestCrossOrg_Matrix_Untraced", "TestCrossOrg_WebSocket_BoundToItsOrganization"}, "detail, status, assign, severity, delete, bulk by id and by filter, evidence items, live channels"},
	"/api/v1/assets": {isoTested, []string{"TestCrossOrg_Matrix_Detail", "TestCrossOrg_Matrix_Bulk", "TestCrossOrg_Matrix_Untraced"},
		"detail, update, archive, delete, bulk status and sync, scan-window evaluation of asset ids"},
	"/api/v1/scans":     {isoTested, []string{"TestCrossOrg_Matrix_Bulk", "TestCrossOrg_Matrix_Detail", "TestCrossOrg_Matrix_RunsApprovalsWebhooks"}, "detail, bulk lifecycle, runs of a scan"},
	"/api/v1/scan-runs": {isoTested, []string{"TestCrossOrg_Matrix_RunsApprovalsWebhooks"}, "run detail, tasks, stages, events, map, outputs, cancel"},
	"/api/v1/mcp/o": {isoTested, []string{"TestMCPAPIKeyAtOwnAddress", "TestTokenIsGoodAtItsOwnAddressOnly", "TestOwnAddressGrantOfAnotherOrganization"},
		"the {key} is the organization itself; a key or token of another organization is refused like an unknown one"},
	"/api/v1/asset-groups":          {isoTested, []string{"TestCrossOrg_Matrix_Bulk", "TestCrossOrg_Matrix_Detail"}, "detail, bulk update and delete"},
	"/api/v1/scope":                 {isoTested, []string{"TestCrossOrg_Matrix_Bulk"}, "bulk delete of targets and exclusions"},
	"/api/v1/remediation":           {isoTested, []string{"TestCrossOrg_Matrix_Detail", "TestCrossOrg_Matrix_Bulk", "TestCrossOrg_Matrix_RunsApprovalsWebhooks"}, "tasks, suggestions (approve, bulk approve), exception preview"},
	"/api/v1/views":                 {isoTested, []string{"TestCrossOrg_Matrix_Detail"}, "saved views"},
	"/api/v1/me":                    {isoTested, []string{"TestCrossOrg_Matrix_Detail"}, "personal dashboards"},
	"/api/v1/api-keys":              {isoTested, []string{"TestCrossOrg_Matrix_Detail"}, "get, revoke, delete"},
	"/api/v1/integrations":          {isoTested, []string{"TestCrossOrg_Matrix_RunsApprovalsWebhooks", "TestCrossOrg_Matrix_Untraced"}, "detail, webhook secrets, signing secret, connector scan now"},
	"/api/v1/exploration":           {isoTested, []string{"TestCrossOrg_Matrix_Untraced"}, "leads: get, approve, dismiss"},
	"/api/v1/scan-window-policies":  {isoTested, []string{"TestCrossOrg_Matrix_Untraced"}, "policies, selector references"},
	"/api/v1/scan-window-overrides": {isoTested, []string{"TestCrossOrg_Matrix_Untraced"}, "revoke, create on a policy"},
	"/api/v1/approvals":             {isoTested, []string{"TestCrossOrg_Matrix_RunsApprovalsWebhooks"}, "finding approvals and group exceptions"},
	"/api/v1/roles":                 {isoTested, []string{"TestCrossOrg_Matrix_RunsApprovalsWebhooks"}, "role detail, bulk member assignment"},
	"/api/v1/groups":                {isoTested, []string{"TestCrossOrg_Matrix_RunsApprovalsWebhooks", "TestAccessGroup_BulkAssignForeignTenantAsset_Skipped"}, "team detail, asset assignment"},
	"/api/v1/repositories":          {isoTested, []string{"TestCrossOrg_Matrix_Branches"}, "branches (keyed by repository, not tenant)"},

	// --- sql: declared (burn-down: add a cross-organization test) ------------------
	"/api/v1/ai":                      {isoSQL, nil, sqlHow},
	"/api/v1/ai-work":                 {isoTested, []string{"TestUndo_OtherTenantIs404"}, "undo of the changes of a run"},
	"/api/v1/api-specs":               {isoSQL, nil, sqlHow},
	"/api/v1/asset-types":             {isoSQL, nil, sqlHow + "; platform types are shared, own types are tenant rows"},
	"/api/v1/assignment-rules":        {isoSQL, nil, sqlHow},
	"/api/v1/attachments":             {isoSQL, nil, sqlHow},
	"/api/v1/attacker-profiles":       {isoSQL, nil, sqlHow},
	"/api/v1/attack-surface":          {isoSQL, nil, sqlHow},
	"/api/v1/audit-logs":              {isoSQL, nil, sqlHow},
	"/api/v1/business-services":       {isoSQL, nil, sqlHow},
	"/api/v1/business-units":          {isoSQL, nil, sqlHow},
	"/api/v1/campaigns":               {isoSQL, nil, sqlHow + "; the kind read: each kind's service reads by tenant and id, and one 404 answers every refusal (TestResolveCampaign_EveryRefusalIsTheSame404)"},
	"/api/v1/capabilities":            {isoSQL, nil, sqlHow + "; platform capabilities are shared"},
	"/api/v1/ci":                      {isoSQL, nil, sqlHow + "; run tokens carry the tenant of the run"},
	"/api/v1/commands":                {isoSQL, nil, sqlHow},
	"/api/v1/comments":                {isoSQL, nil, sqlHow},
	"/api/v1/compensating-controls":   {isoSQL, nil, sqlHow},
	"/api/v1/compliance":              {isoSQL, nil, sqlHow + "; framework catalog is shared"},
	"/api/v1/components":              {isoSQL, nil, sqlHow},
	"/api/v1/content":                 {isoSQL, nil, sqlHow + "; instance catalog is shared"},
	"/api/v1/content-packs":           {isoSQL, nil, sqlHow},
	"/api/v1/content-rules":           {isoSQL, nil, sqlHow},
	"/api/v1/content-sources":         {isoSQL, nil, sqlHow},
	"/api/v1/control-tests":           {isoSQL, nil, sqlHow},
	"/api/v1/credentials":             {isoSQL, nil, sqlHow},
	"/api/v1/ctem-cycles":             {isoSQL, nil, sqlHow},
	"/api/v1/easm":                    {isoSQL, nil, sqlHow},
	"/api/v1/emerging-threats":        {isoSQL, nil, sqlHow},
	"/api/v1/exposures":               {isoSQL, nil, sqlHow},
	"/api/v1/import-mappings":         {isoSQL, nil, sqlHow},
	"/api/v1/iocs":                    {isoSQL, nil, sqlHow},
	"/api/v1/lifecycles":              {isoSQL, nil, sqlHow},
	"/api/v1/lifecycle-sub-statuses":  {isoSQL, nil, sqlHow},
	"/api/v1/mcp-access":              {isoSQL, nil, sqlHow + "; the caller's own connections"},
	"/api/v1/notification-outbox":     {isoSQL, nil, sqlHow},
	"/api/v1/notifications":           {isoSQL, nil, sqlHow + "; the caller's own notices"},
	"/api/v1/assistant":               {isoSQL, nil, sqlHow + "; the caller's own conversations (tenant_id AND user_id)"},
	"/api/v1/operations":              {isoSQL, nil, sqlHow + "; read by its creator only"},
	"/api/v1/organization":            {isoSQL, nil, sqlHow + "; the token's organization is the only one addressable"},
	"/api/v1/pentest":                 {isoSQL, nil, sqlHow + "; campaign membership applies on top"},
	"/api/v1/priority-rules":          {isoSQL, nil, sqlHow},
	"/api/v1/programs":                {isoSQL, nil, sqlHow},
	"/api/v1/proxy-pools":             {isoSQL, nil, sqlHow},
	"/api/v1/relationships":           {isoSQL, nil, sqlHow},
	"/api/v1/reports":                 {isoSQL, nil, sqlHow},
	"/api/v1/scan-approvals":          {isoSQL, nil, sqlHow},
	"/api/v1/scanner-templates":       {isoSQL, nil, sqlHow},
	"/api/v1/scan-profiles":           {isoSQL, nil, sqlHow},
	"/api/v1/scan-workflows":          {isoSQL, nil, "tenant from the token chain; the service answers not found for another tenant's workflow (GetTemplateWithSteps carries the tenant); system workflows are shared"},
	"/api/v1/scan-zones":              {isoSQL, nil, sqlHow},
	"/api/v1/scim-tokens":             {isoSQL, nil, sqlHow},
	"/api/v1/secret-store":            {isoSQL, nil, sqlHow},
	"/api/v1/sensor-pairings":         {isoSQL, nil, sqlHow + "; a pending request has no tenant until its approver's tenant binds it"},
	"/api/v1/sensors":                 {isoSQL, nil, sqlHow},
	"/api/v1/service-accounts":        {isoSQL, nil, sqlHow},
	"/api/v1/simulations":             {isoSQL, nil, sqlHow},
	"/api/v1/sla-policies":            {isoSQL, nil, sqlHow},
	"/api/v1/suppressions":            {isoSQL, nil, sqlHow},
	"/api/v1/tenants":                 {isoSQL, nil, "the {tenant} URL id must be an organization the caller is an active member of (membership middleware); ids below it are resolved inside it"},
	"/api/v1/threat-models":           {isoSQL, nil, sqlHow},
	"/api/v1/tools":                   {isoSQL, nil, sqlHow + "; platform tools are shared, a tenant manages only its own custom tools"},
	"/api/v1/tool-categories":         {isoSQL, nil, sqlHow + "; platform categories are shared"},
	"/api/v1/tool-sources":            {isoSQL, nil, sqlHow},
	"/api/v1/verification-checklists": {isoSQL, nil, sqlHow},
	"/api/v1/vex-statements":          {isoSQL, nil, sqlHow},
	"/api/v1/vulnerability-exposures": {isoSQL, nil, sqlHow},
	"/api/v1/web-endpoints":           {isoSQL, nil, sqlHow},
	"/api/v1/wordlists":               {isoSQL, nil, sqlHow},
	"/api/v1/workflow-runs":           {isoSQL, nil, sqlHow},
	"/api/v1/workflows":               {isoSQL, nil, sqlHow},

	// --- none: not organization data -------------------------------------------------
	"/.well-known/oauth-protected-resource/api/v1/mcp/o": {isoNone, nil, "public OAuth metadata built from the address asked for; it reads no organization, so it answers the same for any well-formed id"},
	"/api/v1/admin":                  {isoNone, nil, "platform-admin realm (RFC-022): accounts in no organization; it addresses organizations by id by design"},
	"/api/v1/auth":                   {isoNone, nil, "authentication flows of the caller's own account and sessions"},
	"/api/v1/brand":                  {isoNone, nil, "instance brand, no tenant data"},
	"/api/v1/invitations":            {isoNone, nil, "an invitation token names the one organization"},
	"/api/v1/oauth":                  {isoNone, nil, "the caller's own MCP consent requests"},
	"/api/v1/platform-content-packs": {isoNone, nil, "platform catalog, read-only"},
	"/api/v1/proxy-test-echoes":      {isoNone, nil, "the token of one live proxy test"},
	"/api/v1/threat-actors":          {isoNone, nil, "global threat actor catalog"},
	"/api/v1/threat-intel":           {isoNone, nil, "global EPSS and KEV feeds"},
	"/api/v1/users":                  {isoNone, nil, "the caller's own account (users are not organization rows)"},
	"/api/v1/vulnerabilities":        {isoNone, nil, "global CVE catalog; the affected-assets lists are filtered by tenant and scope in SQL"},
	"/api/v2/sensor":                 {isoNone, nil, "sensor protocol: the tenant comes from the sensor key, never from the request"},
	"/hooks/content-sources":         {isoNone, nil, "the source named in the URL and its own secret decide the one tenant"},
	"/hooks/github-integrations":     {isoNone, nil, "the integration named in the URL and its own HMAC secret decide the one tenant"},
	"/hooks/jira-integrations":       {isoNone, nil, "the integration named in the URL and its own HMAC secret decide the one tenant"},
	"/scim/v2":                       {isoNone, nil, "SCIM provisioning: the per-tenant bearer token decides the tenant"},
}

// tenantIsolationRoutes holds the routes that are not in the baseline: one
// entry per new route with a path id, as "METHOD /full/path" -> "test:
// TestName" (a cross-organization test that exists) or "scope: <why an id
// alone is safe>".
var tenantIsolationRoutes = map[string]string{ //nolint:gochecknoglobals // registry
	"POST /api/v1/sensors/{id}/pause":                                      "test: TestSensorPauseRoutes_DB",
	"POST /api/v1/sensors/{id}/resume":                                     "test: TestSensorPauseRoutes_DB",
	"GET /api/v1/organization/access-reviews/{id}/export":                  "test: TestAccessReview_Export",
	"POST /api/v1/ai-work/runs/{id}/undo":                                  "test: TestUndo_OtherTenantIs404",
	"GET /api/v1/campaigns/{id}/work-summary":                              "test: TestCrossOrg_CampaignJobs",
	"GET /api/v1/campaigns/{id}/work-items":                                "test: TestCrossOrg_CampaignJobs",
	"POST /api/v1/campaigns/{id}/work-items":                               "test: TestCrossOrg_CampaignJobs",
	"GET /api/v1/campaigns/{id}/work-items/{wid}":                          "test: TestCrossOrg_CampaignJobs",
	"PATCH /api/v1/campaigns/{id}/work-items/{wid}":                        "test: TestCrossOrg_CampaignJobs",
	"POST /api/v1/campaigns/{id}/work-items/{wid}/findings":                "test: TestCrossOrg_CampaignJobs",
	"DELETE /api/v1/campaigns/{id}/work-items/{wid}/findings/{finding_id}": "test: TestCrossOrg_CampaignJobs",
	"GET /api/v1/asset-groups/{id}/breakdown":                              "test: TestCrossOrg_Matrix_Detail",
	// Each organization's own MCP address.
	"POST /api/v1/mcp/o/{key}":                                     "test: TestMCPAPIKeyAtOwnAddress",
	"GET /.well-known/oauth-protected-resource/api/v1/mcp/o/{key}": "scope: public metadata that echoes the address asked for and reads no organization",
	"POST /api/v1/mcp-access/my-connections/{id}/person-reach":     "test: TestMCP_ReadAsMeIsOnlyTheirOwn",
	"POST /api/v1/mcp-access/my-connections/{id}/ask-first":        "test: TestMCP_APersonDecidesWhenAnApplicationAsks",
	"DELETE /api/v1/mcp-access/my-connections/{id}/ask-first":      "test: TestMCP_APersonDecidesWhenAnApplicationAsks",
	"GET /api/v1/mcp-access/confirmations/{id}/records":            "test: TestMCP_ConfirmationRecords",
	// Knowledge files: every route answers 404 for another organization's file.
	"DELETE /api/v1/ai/knowledge/files/{id}":                    "test: TestKnowledgeFileRoutes_DB",
	"DELETE /api/v1/ai/knowledge/files/{id}/draft":              "test: TestKnowledgeFileRoutes_DB",
	"GET /api/v1/findings/{id}/agent-work":                      "test: TestAIAgentWork_Stops",
	"POST /api/v1/mcp-access/work-items/{id}/cancel":            "test: TestAIAgentWork_Stops",
	"PUT /api/v1/mcp-access/my-agents/{client_ref}/kinds":       "test: TestAIAgentWork_KindsAreAgreedByThePerson",
	"GET /api/v1/ai/knowledge/files/{id}":                       "test: TestKnowledgeFileRoutes_DB",
	"GET /api/v1/ai/knowledge/files/{id}/versions/{version_id}": "test: TestKnowledgeFileRoutes_DB",
	"GET /api/v1/ai/knowledge/sources/{id}/readers":             "test: TestKnowledgeFileRoutes_DB",
	"POST /api/v1/ai/knowledge/files/{id}/approve":              "test: TestKnowledgeFileRoutes_DB",
	"POST /api/v1/ai/knowledge/files/{id}/draft":                "test: TestKnowledgeFileRoutes_DB",
	"POST /api/v1/ai/knowledge/files/{id}/reject":               "test: TestKnowledgeFileRoutes_DB",
	"POST /api/v1/ai/knowledge/files/{id}/versions":             "test: TestKnowledgeFileRoutes_DB",
	"PATCH /api/v1/ai/knowledge/files/{id}":                     "test: TestKnowledgeFileRoutes_DB",
	"PUT /api/v1/ai/knowledge/files/{id}/draft":                 "test: TestKnowledgeFileRoutes_DB",
	// Values hidden in a pentest write-up: another organization's finding, and
	// one outside the caller's campaigns, answers 404 with nothing audited.
	"POST /api/v1/findings/{id}/hidden-text/reveal": "test: TestPentestText_Reveal_DB",
	// What a new key of a service account would read: the account is read by
	// tenant and id first, and another organization's answers 404.
	"GET /api/v1/service-accounts/{id}/api-keys/reach": "test: TestServiceAccountKeyReach_DB",
	// Taking the details of findings from a connected application: read and
	// changed by tenant and id, another organization's connection is not found.
	"POST /api/v1/mcp-access/my-connections/{id}/without-details": "test: TestFindingDetails_CanBeTakenBack",
	"POST /api/v1/mcp-access/connections/{id}/without-details":    "test: TestFindingDetails_CanBeTakenBack",
	// A prepared sign-in connection is read by tenant and id; another
	// organization's answers 404.
	"PUT /api/v1/organization/settings/sso/drafts/{draft_id}":          "test: TestSSOSettings_CrossTenant",
	"DELETE /api/v1/organization/settings/sso/drafts/{draft_id}":       "test: TestSSOSettings_CrossTenant",
	"POST /api/v1/organization/settings/sso/drafts/{draft_id}/tests":   "test: TestSSOSettings_CrossTenant",
	"GET /api/v1/organization/settings/sso/drafts/{draft_id}/review":   "test: TestSSOSettings_CrossTenant",
	"POST /api/v1/organization/settings/sso/drafts/{draft_id}/reject":  "test: TestSSOSettings_CrossTenant",
	"POST /api/v1/organization/settings/sso/drafts/{draft_id}/turn-on": "test: TestSSOSettings_CrossTenant",
	"GET /api/v1/organization/settings/sso/draft-tests/{test_id}":      "test: TestSSOSettings_CrossTenantDraftTest",
	// A finding's ticket route: another organization's finding answers 404
	// (data-scope guard), tested for both the saved table and draft routes.
	"GET /api/v1/findings/{id}/ticket-options": "test: TestTicketOptions_ScopeAndPermission_DB",
	"GET /api/v1/findings/{id}/ticket-route":   "test: TestTicketRoutes_FindingRouteScopeAndCreate",
	// Who checks a finding: another organization's finding answers 404.
	"PUT /api/v1/findings/{id}/reviewer":           "test: TestReviewer_WhoMayHaveIt_DB",
	"DELETE /api/v1/findings/{id}/reviewer":        "test: TestReviewer_WhoMayHaveIt_DB",
	"GET /api/v1/findings/{id}/possible-reviewers": "test: TestReviewer_WhoMayHaveIt_DB",
	// What became of an invitation's e-mail: another organization's invitation
	// answers like an unknown one.
	"GET /api/v1/organization/invitations/{invitation_id}/email": "test: TestGetInvitationEmail_OtherOrganizationLikeUnknown",
	// The kind of a campaign id: each kind's service reads by tenant and id, and
	// another organization's id answers the one 404 of every refusal.
	"GET /api/v1/campaigns/{id}": "scope: the tenant comes from the token and each kind reads by tenant and id; every refusal is one identical 404 (TestResolveCampaign_EveryRefusalIsTheSame404)",
	// The sensor of a private range: another organization's entry, and another
	// organization's sensor on an own entry, answer 404.
	"POST /api/v1/scope/targets/{id}/sensor": "test: TestCrossOrg_Matrix_Detail",
	// A person's own assistant conversation: another organization (and another
	// person of the same one) gets not found on every statement.
	"DELETE /api/v1/assistant/conversations/{id}":          "test: TestAssistant_AnswerStreamsAndReopens",
	"GET /api/v1/assistant/conversations/{id}":             "test: TestAssistant_AnswerStreamsAndReopens",
	"POST /api/v1/assistant/conversations/{id}/messages":   "test: TestAssistant_AnswerStreamsAndReopens",
	"POST /api/v1/assistant/conversations/{id}/cancel":     "test: TestAssistant_AnswerStreamsAndReopens",
	"POST /api/v1/findings/{id}/ticket-route/test":         "test: TestTicketRoutes_FindingRouteScopeAndCreate",
	"GET /api/v1/pentest/groups/{group_id}/campaign-roles": "test: TestPentestCampaignGroupGrants_TenantIsolationAndLead",
	"GET /api/v1/scan-runs/{id}/scope-decisions":           "test: TestCrossOrg_Matrix_RunsApprovalsWebhooks",
	"GET /api/v1/scan-runs/{id}/log":                       "test: TestCrossOrg_Matrix_RunsApprovalsWebhooks",
	// Public SAML addresses: the path key selects one connection, its tenant
	// comes from the stored row, and the organization's slug never resolves.
	"GET /api/v1/integrations/{id}/ticket-sync":                          "test: TestTicketSync_SwitchAuthzAndTenant_DB",
	"PUT /api/v1/integrations/{id}/ticket-sync":                          "test: TestTicketSync_SwitchAuthzAndTenant_DB",
	"GET /api/v1/integrations/{id}/ticketing-status":                     "test: TestTicketingStatus_ReaderManagerAndTenant_DB",
	"GET /api/v1/integrations/{id}/jira/projects":                        "test: TestJiraProjects_OfOneConnection",
	"GET /api/v1/integrations/edge-links/{id}":                           "test: TestEdgeLink_OtherTenantGetsNotFound",
	"POST /api/v1/integrations/edge-links/{id}/approve":                  "test: TestEdgeLink_OtherTenantGetsNotFound",
	"POST /api/v1/integrations/edge-links/{id}/revoke":                   "test: TestEdgeLink_OtherTenantGetsNotFound",
	"GET /api/v1/integrations/{id}/scope-objects":                        "test: TestCrossOrg_Matrix_Untraced",
	"GET /api/v1/integrations/{id}/scope-objects/{object_id}":            "test: TestCrossOrg_Matrix_Untraced",
	"POST /api/v1/integrations/{id}/scope/approve":                       "test: TestConnectorScopeHold_DB",
	"POST /api/v1/integrations/{id}/disconnect":                          "test: TestDisconnectKeepHistory_KeepsLinksDropsCredentials_DB",
	"PUT /api/v2/sensor/commands/{command_id}/sync-objects/{kind}/{seq}": "test: TestEdgeSyncUpload_OnlyTheAssignedSensorOfTheTenant",
	"GET /api/v1/auth/saml/{connection}/login":                           "test: TestSAMLConnection_LegacyKeyIsFrozenAgainstSlugTakeover",
	"POST /api/v1/auth/saml/{connection}/login":                          "test: TestSAMLConnection_LegacyKeyIsFrozenAgainstSlugTakeover",
	"GET /api/v1/auth/saml/{connection}/metadata":                        "scope: public SP metadata built from the path key and APP_URL only; it reads no row of any organization",
	"POST /api/v1/admin/tenants/{tenantId}/sso/saml/address":             "scope: platform console write under the console's tenant scope middleware; it reserves an id for that organization only and reads nothing of another",
	"POST /api/v1/admin/platform-users/{user_id}/setup-code":             "scope: platform console write behind platform.users.credentials (owner and super admin), fresh step-up and audit; the id names an account, not a record of an organization, and the code goes only to the administrator who asked, usable only in that account's own session",
	"POST /api/v1/admin/platform-users/{user_id}/owner-email":            "scope: platform console write behind support role, fresh step-up and audit; the organization comes from the body and the service changes only a pending owner of exactly that organization (any other user answers not pending or not found)",
	"POST /api/v1/admin/alert-destinations/{id}/test":                    "scope: platform console, super admin only; the id is the word email or webhook and names a setting of the installation, never a row of an organization",
	"POST /api/v1/admin/alert-destinations/{id}/seen":                    "scope: platform console, super admin only; the id is the word email or webhook and names a setting of the installation, never a row of an organization",
	"DELETE /api/v1/admin/administrators/promotions/{id}":                "scope: platform console, super admin only; an admin promotion belongs to no organization and the id names the console's own row",
	"GET /api/v1/admin/shared-sensors/{sensor_id}/manifest":              "test: TestAdminSharedSensorReads_DB",
	"GET /api/v1/admin/shared-sensors/{sensor_id}/config-report":         "test: TestAdminSharedSensorReads_DB",
	"POST /api/v1/admin/shared-sensors/{sensor_id}/position":             "test: TestSharedSensorPosition_Routes_DB",
	"PUT /api/v1/sensors/{id}/position":                                  "test: TestSensorPosition_Routes_DB",
	"POST /api/v1/auth/saml/{connection}/acs":                            "test: TestSAMLConnection_ResponseForAnotherConnectionIsRefused",
	"POST /api/v1/auth/saml/{connection}/test":                           "test: TestSAMLTest_LinkSingleUseAndBoundToConnection",
	"POST /api/v1/admin/tenants/{tenantId}/sso/saml-tests":               "scope: platform console route under the console's tenant scope middleware; it reads that organization's SAML address and values only",
	"GET /api/v1/admin/tenants/{tenantId}/sso/saml-tests/{test_id}":      "test: TestSAMLTest_ResultOnlyForRequesterInOrganization",
	"GET /api/v1/assets/{id}/addresses":                                  "test: TestNameAddresses_DataScopeAndTenant",
	"GET /api/v1/ci/pipelines/{id}/retire-preview":                       "test: TestCICoverageHandlerIsolation",
	"POST /api/v1/ci/trust-configs/{id}/allow":                           "test: TestCIRefusal_WorkflowValueAndAllow",
	"POST /api/v1/findings/bulk-dismissals/{id}/reopen":                  "test: TestBulkDismiss_Undo_DB",
	"GET /api/v1/findings/{id}/decision-reviews/":                        "test: TestKeepDecision_DB",
	"GET /api/v1/findings/{id}/closure-proposal/":                        "test: TestClosureProposalOfFinding_WhoMayRead_DB",
	"GET /api/v1/findings/{id}/kept-open/":                               "test: TestKeptOpen_WhoMayDoWhat_DB",
	"DELETE /api/v1/findings/{id}/kept-open/":                            "test: TestKeptOpen_WhoMayDoWhat_DB",
	"POST /api/v1/findings/{id}/decision-reviews/keep":                   "test: TestKeepDecision_DB",
	"DELETE /api/v1/findings/{id}/ai-triage/request":                     "test: TestAIQueueRoutes_WhoMayDoWhat_DB",
	"GET /api/v1/findings/ai-checks/{id}":                                "test: TestAICheckRoutes_WhoMayDoWhat_DB",
	"PATCH /api/v1/findings/ai-checks/{id}":                              "test: TestAICheckRoutes_WhoMayDoWhat_DB",
	"POST /api/v1/findings/ai-checks/{id}/start":                         "test: TestAICheckRoutes_WhoMayDoWhat_DB",
	"POST /api/v1/findings/ai-checks/{id}/run":                           "test: TestAICheckRoutes_WhoMayDoWhat_DB",
	"POST /api/v1/findings/ai-checks/{id}/suspend":                       "test: TestAICheckRoutes_WhoMayDoWhat_DB",
	"POST /api/v1/findings/ai-checks/{id}/visits":                        "test: TestAICheckRoutes_WhoMayDoWhat_DB",
	"POST /api/v1/findings/ai-checks/{id}/reactivate":                    "test: TestAICheckRoutes_WhoMayDoWhat_DB",
	"POST /api/v1/findings/ai-checks/{id}/cancel":                        "test: TestAICheckRoutes_WhoMayDoWhat_DB",
	"POST /api/v1/findings/ai-checks/{id}/claim":                         "test: TestAICheckRoutes_WhoMayDoWhat_DB",
	"GET /api/v1/findings/ai-checks/{id}/trial":                          "test: TestAICheckRoutes_WhoMayDoWhat_DB",
	"GET /api/v1/findings/ai-checks/{id}/trial/summary":                  "test: TestAICheckRoutes_WhoMayDoWhat_DB",
	"POST /api/v1/findings/ai-checks/{id}/trial/additions":               "test: TestAICheckRoutes_WhoMayDoWhat_DB",
	"POST /api/v1/findings/ai-checks/{id}/judgements/{finding_id}":       "test: TestAICheckRoutes_WhoMayDoWhat_DB",
	"GET /api/v1/findings/ai-checks/{id}/unanswered":                     "test: TestAICheckRoutes_Unanswered_DB",
	"GET /api/v1/findings/ai-checks/{id}/answer-groups":                  "test: TestAICheckRoutes_WhoMayDoWhat_DB",
	"GET /api/v1/findings/ai-checks/{id}/answer-groups/{key}":            "test: TestAICheckRoutes_WhoMayDoWhat_DB",
	"POST /api/v1/findings/ai-checks/{id}/answer-groups/{key}/preview":   "test: TestAICheckRoutes_WhoMayDoWhat_DB",
	"POST /api/v1/findings/ai-checks/{id}/answer-groups/{key}/apply":     "test: TestAICheckRoutes_WhoMayDoWhat_DB",
	"GET /api/v1/findings/ai-checks/{id}/one-by-one":                     "test: TestAICheckRoutes_OneByOneAndTime_DB",
	"GET /api/v1/findings/ai-checks/{id}/export":                         "test: TestAICheckRoutes_Export_DB",
	"GET /api/v1/findings/ai-checks/{id}/answers/{finding_id}":           "test: TestAICheckRoutes_WhoMayDoWhat_DB",
	"GET /api/v1/findings/{id}/ai-check/":                                "test: TestAICheckRoutes_WhoMayDoWhat_DB",
	"GET /api/v1/admin/tenants/{tenantId}/ai-budget":                     "test: TestAdminAIBudget_Routes_DB",
	"PUT /api/v1/admin/tenants/{tenantId}/ai-budget":                     "test: TestAdminAIBudget_Routes_DB",
	"DELETE /api/v1/admin/tenants/{tenantId}/ai-budget":                  "test: TestAdminAIBudget_Routes_DB",
	"PUT /api/v1/findings/{id}/ai-triage/look":                           "test: TestAIQuestionRoutes_DB",
	"DELETE /api/v1/findings/{id}/ai-triage/waiting":                     "test: TestAIQueueRoutes_WhoMayDoWhat_DB",
	"GET /api/v1/sla-policies/{id}/default-preview":                      "test: TestSLADefaultPreview_DB",
	"PUT /api/v1/ai/agents/{id}/executor":                                "test: TestAIWorker_ChangeExecutor_DB",
	"GET /api/v1/ci/trust-configs/{id}/new-repositories":                 "test: TestCIAllProjects_PendingApproveBlock",
	"POST /api/v1/ci/trust-configs/{id}/new-repositories/decisions":      "test: TestCIAllProjects_PendingApproveBlock",
	"POST /api/v1/approvals/batches/{id}/self-approve":                   "test: TestGroupException_SoleOwnerSelfApprove_DB",
	"POST /api/v1/approvals/batches/{id}/items/{finding_id}/reject":      "test: TestGroupException_LeaveOutMember_DB",
	"GET /api/v1/assets/{id}/web-paths/":                                 "test: TestWebPaths_TenantAndDataScope_DB",
	"GET /api/v1/emerging-threats/{id}/response":                         "test: TestEmergingThreatResponse_AuthzScopeAndIdempotency_DB",
	"POST /api/v1/emerging-threats/{id}/response":                        "test: TestEmergingThreatResponse_AuthzScopeAndIdempotency_DB",
	"POST /api/v1/assets/{id}/owner-confirmation":                        "test: TestOwnerConfirmation_Answers",
	"POST /api/v1/me/memberships/{id}/leave":                             "scope: the id only selects the caller's own membership (GetMembership with the token's user and that organization); any organization the caller is not a member of answers 404 and nothing is read or changed",

	// Turning a sign-in connection off at once.
	"GET /api/v1/admin/tenants/{tenantId}/sso/lock":                                  "scope: platform console read under the console's tenant scope middleware; the lock is read by the organization in the path",
	"POST /api/v1/admin/tenants/{tenantId}/sso/lock":                                 "scope: platform console write under the console's tenant scope middleware; it locks that organization and ends its own sessions only (TestLockByItself)",
	"POST /api/v1/admin/tenants/{tenantId}/sso/unlock":                               "scope: platform console write under the console's tenant scope middleware; it removes that organization's lock only",
	"GET /api/v1/admin/tenants/{tenantId}/sso/connections/{connection_id}/turn-off":  "test: TestEmergencyOff_CountsAndDefaultsToLocked",
	"POST /api/v1/admin/tenants/{tenantId}/sso/connections/{connection_id}/turn-off": "test: TestEmergencyOff_CountsAndDefaultsToLocked",

	// Identity provider sign-in test and set-up.
	"POST /api/v1/admin/tenants/{tenantId}/sso/identity-provider-tests":          "test: TestSSOTest_OnlyRequesterInOrganization",
	"GET /api/v1/admin/tenants/{tenantId}/sso/identity-provider-tests/{test_id}": "test: TestSSOTest_OnlyRequesterInOrganization",
	"POST /api/v1/auth/sso-test/{provider}":                                      "test: TestSSOTest_StartRulesAndToken",
	"GET /api/v1/auth/sso-test/{provider}/callback":                              "test: TestSSOTest_StatesDoNotMix",
	"GET /api/v1/organization/settings/sso/connections/{id}/removal":             "test: TestSSOSettings_OtherOrganizationsConnection",
	"POST /api/v1/organization/settings/sso/connections/{id}/disconnect":         "test: TestSSOSettings_OtherOrganizationsConnection",
	"POST /api/v1/admin/tenants/{tenantId}/sso/entra-directory":                  "scope: platform console route under the console's tenant scope middleware; it reads a public document of a domain and no organization data",
}

// baselineCap is the number of id routes the baseline held when the guard was
// added. It only goes down: raise it and the guard has stopped guarding.
const baselineCap = 1019

func readIsolationBaseline(t *testing.T) map[string]bool {
	t.Helper()
	f, err := os.Open(filepath.Join(repoRoot(t), "tests", "unit", "testdata", "tenant_isolation_baseline.txt"))
	if err != nil {
		t.Fatalf("read the baseline: %v", err)
	}
	defer f.Close()
	out := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" && !strings.HasPrefix(line, "#") {
			out[line] = true
		}
	}
	return out
}

// lookupIsolation returns the registry entry whose key is the longest path
// prefix of the route (at a segment boundary).
func lookupIsolation(path string) (string, isolationDecl, bool) {
	best, found := "", isolationDecl{}
	for key, d := range tenantIsolationRegistry {
		if (path == key || strings.HasPrefix(path, key+"/")) && len(key) > len(best) {
			best, found = key, d
		}
	}
	return best, found, best != ""
}

var testFuncRe = regexp.MustCompile(`(?m)^func (Test[A-Za-z0-9_]+)\(`)

// existingTests lists every Test function of every _test.go file under the
// server module.
func existingTests(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	err := filepath.WalkDir(repoRoot(t), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "node_modules" || d.Name() == ".git") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		for _, m := range testFuncRe.FindAllSubmatch(b, -1) {
			out[string(m[1])] = true
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk tests: %v", err)
	}
	return out
}

func TestEveryIDRouteDeclaresItsTenantIsolation(t *testing.T) {
	routes := parseRoutes(t)
	baseline := readIsolationBaseline(t)
	tests := existingTests(t)

	var unregistered, newRoutes, badEntries []string
	seen := map[string]bool{}
	used := map[string]bool{}
	counts := map[isolationKind]int{}
	for _, r := range routes {
		if !strings.Contains(r.path, "{") {
			continue
		}
		id := r.method + " " + r.path
		seen[id] = true
		key, d, ok := lookupIsolation(r.path)
		if !ok {
			unregistered = append(unregistered, id+"  ("+r.pos+")")
			continue
		}
		used[key] = true
		counts[d.kind]++
		if baseline[id] {
			continue
		}
		decl, has := tenantIsolationRoutes[id]
		switch {
		case !has:
			newRoutes = append(newRoutes, id+"  ("+r.pos+")")
		case strings.HasPrefix(decl, "test:"):
			if name := strings.TrimSpace(strings.TrimPrefix(decl, "test:")); !tests[name] {
				badEntries = append(badEntries, id+": test "+name+" does not exist")
			}
		case strings.HasPrefix(decl, "scope:") && len(strings.TrimSpace(strings.TrimPrefix(decl, "scope:"))) >= 20:
		default:
			badEntries = append(badEntries, id+`: the entry must be "test: TestName" or "scope: <at least 20 characters on why an id alone is safe>"`)
		}
	}
	sort.Strings(unregistered)
	sort.Strings(newRoutes)
	if len(unregistered) > 0 {
		t.Errorf("a route with a path id has no tenant-isolation declaration: add its path prefix to tenantIsolationRegistry in "+isolationFile+
			" (tested with named cross-organization tests, sql, or none with the reason):\n  %s", strings.Join(unregistered, "\n  "))
	}
	if len(newRoutes) > 0 {
		t.Errorf("a route with a path id was added: write a cross-organization test (a token of B, the id of A: server/internal/server/xorg_*_db_test.go) "+
			"and add the route to tenantIsolationRoutes in "+isolationFile+` as "test: TestName", or as "scope: <why an id alone is safe>":`+"\n  %s",
			strings.Join(newRoutes, "\n  "))
	}
	if len(badEntries) > 0 {
		t.Errorf("tenantIsolationRoutes in "+isolationFile+":\n  %s", strings.Join(badEntries, "\n  "))
	}

	// Entries that match nothing, tested entries naming tests that do not
	// exist, and a baseline that kept a removed route or grew.
	var stale, missingTests, shrink []string
	for key, d := range tenantIsolationRegistry {
		if !used[key] {
			stale = append(stale, key)
		}
		if d.kind == isoTested {
			if len(d.tests) == 0 {
				missingTests = append(missingTests, key+": a tested entry names no test")
			}
			for _, name := range d.tests {
				if !tests[name] {
					missingTests = append(missingTests, key+": test "+name+" does not exist")
				}
			}
		}
		if d.note == "" {
			missingTests = append(missingTests, key+": the note says nothing")
		}
	}
	for id := range baseline {
		if !seen[id] {
			shrink = append(shrink, id)
		}
	}
	for id := range tenantIsolationRoutes {
		if !seen[id] {
			stale = append(stale, id)
		}
	}
	sort.Strings(stale)
	sort.Strings(missingTests)
	sort.Strings(shrink)
	if len(stale) > 0 {
		t.Errorf("a route was removed or renamed: update "+isolationFile+": entries that match no route:\n  %s", strings.Join(stale, "\n  "))
	}
	if len(missingTests) > 0 {
		t.Errorf("update "+isolationFile+":\n  %s", strings.Join(missingTests, "\n  "))
	}
	if len(shrink) > 0 {
		t.Errorf("a route was removed or renamed: delete it from testdata/tenant_isolation_baseline.txt (the list only shrinks):\n  %s", strings.Join(shrink, "\n  "))
	}
	if len(baseline) > baselineCap {
		t.Errorf("testdata/tenant_isolation_baseline.txt has %d routes, the cap is %d: a new route needs its own entry in tenantIsolationRoutes, not a baseline line",
			len(baseline), baselineCap)
	}

	var declared []string
	for key, d := range tenantIsolationRegistry {
		if d.kind == isoSQL {
			declared = append(declared, key)
		}
	}
	sort.Strings(declared)
	t.Logf("id routes by isolation kind: %v; prefixes declared only (no cross-organization test yet): %s", counts, strings.Join(declared, " "))
}

// The longest prefix wins and only at a segment boundary.
func TestTenantIsolationLookup(t *testing.T) {
	cases := map[string]isolationKind{
		"/api/v1/findings/{id}":          isoTested,
		"/api/v1/findings/{id}/comments": isoTested,
		"/api/v1/scan-runs/{id}":         isoTested,
		"/api/v1/scans/{id}":             isoTested,
		"/api/v1/admin/orgs/{id}":        isoNone,
		"/scim/v2/Users/{id}":            isoNone,
	}
	for path, want := range cases {
		if _, got, ok := lookupIsolation(path); !ok || got.kind != want {
			t.Errorf("%s: kind %q, want %q", path, got.kind, want)
		}
	}
	// scan-runs must not be read as scans, nor assets-xyz as assets.
	if key, _, _ := lookupIsolation("/api/v1/assetsx/{id}"); key == "/api/v1/assets" {
		t.Error("a prefix matched inside a path segment")
	}
	if _, _, ok := lookupIsolation("/api/v1/brand-new-surface/{id}"); ok {
		t.Error("an unregistered route matched; the gate would not catch it")
	}
}
