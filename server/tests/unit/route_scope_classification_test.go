package unit

import (
	"sort"
	"strings"
	"testing"
)

// The data-surface registry: every HTTP route says how it relates to the
// Layer 2 data scope (research doc 15 §5.1 and §5.10, P1-3). A route added
// without a classification fails TestEveryRouteHasADataScopeClass, so a new
// asset-derived read cannot ship unscoped without someone deciding, in
// review, that it is meant to be. Matching is by the longest path prefix
// (method-agnostic unless the key starts with a method), so a whole module
// is classified once and the exceptions inside it are listed explicitly. A
// key ending in "$" matches its one path exactly, for a single route whose
// path is also the prefix of others.
//
// Classes:
//   - scoped: rows derived from assets are filtered to the caller's data
//     scope (route guard, enforcer or SQL condition); by id out of scope is 404.
//   - partial: rows are scoped, some counts or summaries are tenant-wide by
//     design (documented in authorization-matrix.md) or not yet scoped.
//   - gap: asset-derived data that is NOT yet limited to the caller's scope.
//     The note must cite the research finding (L-xx or §) that tracks it.
//   - separate: another access model decides (pentest campaign membership).
//   - config: tenant configuration or administration, not asset-derived data
//     (still permission-gated; see route_authz_coverage_test.go).
//   - system: authentication, the caller's own data, sensor protocols, the
//     platform-admin realm, global catalogs and public endpoints.
//
// registryFile is named in every failure so whoever added or removed a route
// knows what to edit.
const registryFile = "server/tests/unit/route_scope_classification_test.go (dataSurfaceRegistry)"

type dataScopeClass string

const (
	classScoped   dataScopeClass = "scoped"
	classPartial  dataScopeClass = "partial"
	classGap      dataScopeClass = "gap"
	classSeparate dataScopeClass = "separate"
	classConfig   dataScopeClass = "config"
	classSystem   dataScopeClass = "system"
)

type dataSurface struct {
	class dataScopeClass
	note  string
}

var dataSurfaceRegistry = map[string]dataSurface{
	// --- system --------------------------------------------------------------
	"/health":                               {classSystem, "public liveness"},
	"/ready":                                {classSystem, "public readiness"},
	"/metrics":                              {classSystem, "operator metrics (bearer)"},
	"/openapi.yaml":                         {classSystem, "public API spec"},
	"/docs":                                 {classSystem, "public API docs"},
	"/.well-known/oauth-protected-resource": {classSystem, "public MCP resource metadata (RFC 9728), no tenant data"},
	"/.well-known/oauth-protected-resource/api/v1/mcp": {classSystem, "public MCP resource metadata (RFC 9728), no tenant data"},
	"/.well-known/oauth-authorization-server":          {classSystem, "public MCP authorization server metadata (RFC 8414), no tenant data"},
	"/oauth/authorize":                            {classSystem, "MCP OAuth authorization endpoint: stores a request, no tenant data"},
	"/oauth/token":                                {classSystem, "MCP OAuth token endpoint: issues tokens of a consented grant, no tenant data"},
	"/oauth/revoke":                               {classSystem, "MCP OAuth revocation endpoint, no tenant data"},
	"/oauth/register":                             {classSystem, "MCP OAuth dynamic client registration (RFC 7591, off by default), no tenant data"},
	"/oauth/device_authorization":                 {classSystem, "MCP OAuth device authorization (RFC 8628): stores a terminal's request, no tenant data"},
	"/api/v1/oauth/device":                        {classSeparate, "the caller enters a terminal's user code: claims that request for themselves (RFC-062 §6a), no tenant data"},
	"/api/v1/oauth/requests/{id}":                 {classSeparate, "the caller's own MCP consent request (RFC-062): client and scope names, no tenant data"},
	"/api/v1/oauth/requests/{id}/approve":         {classSeparate, "the caller's own MCP consent decision (RFC-062)"},
	"/api/v1/oauth/requests/{id}/deny":            {classSeparate, "the caller's own MCP consent decision (RFC-062)"},
	"/api/v1/oauth/requests/{id}/access-request":  {classSeparate, "the caller's own blocked MCP consent: asks administrators to approve its publisher (RFC-062)"},
	"/api/v1/mcp-access/my-agents":                {classSeparate, "the caller's own connected AI agents (docs/specs/agent-work.md)"},
	"/api/v1/agent-work":                          {classScoped, "gives findings to the caller's own AI agent: a finding out of the caller's data scope answers NOT_FOUND"},
	"/api/v1/mcp-access/work-items":               {classSeparate, "stops a piece of work: for its giver or an administrator of the organization (404 otherwise)"},
	"/api/v1/oauth/requests/{id}/allow-publisher": {classConfig, "organization MCP policy: approves the publisher of the caller's consent request (RFC-062)"},
	"/api/v1/licenses":                            {classSystem, "third-party notices of the build"},
	"/api/v1/version":                             {classSystem, "build identity"},
	"/api/v1/announcements":                       {classSystem, "platform operator notices (plain text); no tenant data"},
	"/api/v1/proxy-test-echoes":                   {classSystem, "the proxy test's echo: answers the caller's own address for the token of one live test command; no tenant data"},
	"/api/v1/brand$":                              {classSystem, "instance brand shown before sign-in; server configuration, no tenant data"},
	"/api/v1/brand/images/":                       {classSystem, "instance brand images; server configuration, no tenant data"},
	"/api/v1/legal":                               {classSystem, "operator legal information shown before sign-in; no tenant data"},
	"/api/v1/client-errors":                       {classSystem, "web error kind for operator metrics; reads and stores nothing"},
	"/api/v1/auth":                                {classSystem, "authentication flows"},
	"/api/v1/users":                               {classSystem, "the caller's own account"},
	"/api/v1/me":                                  {classSystem, "the caller's own permissions, groups and assets"},
	"/api/v1/me/pins":                             {classScoped, "the caller's own sidebar pins; a saved view shows only while visible, view counts compiled as the caller"},
	"/api/v1/rule-suggestions":                    {classScoped, "suggested rules for the add-rule forms: tag, crown jewel, criticality, asset group and license counts over the assets the caller may list (dataScopeCondAt); templates only when the scope cannot be resolved (docs/architecture/rule-suggestions.md)"},
	"/api/v1/me/inbox":                            {classScoped, "the caller's own Inbox counts; each queue counted by its list's service as the caller (tenant, data scope, pentest rule), a queue without its permission left out (docs/architecture/my-work.md)"},
	"/api/v1/ai":                                  {classScoped, "AI agents (tenant-bound service accounts with accountable owners) and their runs: a run is read only by a caller who can see its subject finding (404 out of scope; docs/architecture/ai-analysis.md)"},
	"/api/v1/operations":                          {classScoped, "an operation is read by its creator only (tenant and creator bound, 404 otherwise); a bulk change by filter recompiles the filter as the caller (docs/architecture/operations.md)"},
	"/api/v1/query":                               {classScoped, "custom queries compile through filterspec as the caller: tenant, data scope, pentest member rule and mandatory exclusions are injected into every statement (docs/architecture/query-language.md)"},
	"/api/v1/views":                               {classSystem, "the caller's saved views and those shared with their groups, per registered page key and its list's read permission (checked by the service); a view holds a query or page params, never rows, and runs as the viewer, scoped (docs/architecture/saved-views.md)"},
	"/api/v1/invitations":                         {classSystem, "invitation acceptance (token)"},
	"/api/v2/sensor":                              {classSystem, "sensor protocol v2 (write-only, tenant from the key)"},
	"/api/v1/platform":                            {classSystem, "platform sensors"},
	"/api/v1/admin":                               {classSystem, "platform-admin realm (RFC-022)"},
	"/scim/v2":                                    {classSystem, "SCIM provisioning (per-tenant bearer)"},
	"/api/v1/module-presets":                      {classSystem, "module preset catalog"},
	"/api/v1/permissions":                         {classSystem, "permission catalog"},
	"/api/v1/asset-types":                         {classSystem, "asset type registry"},
	"/api/v1/tools":                               {classConfig, "tool catalog (platform + own custom tools) with the tenant's settings of it"},
	"/api/v1/tool-categories":                     {classConfig, "tool categories (platform + own custom)"},
	"/api/v1/capabilities":                        {classConfig, "capability catalog (platform + own custom) with the usage by the tenant own tools and sensors"},
	"/api/v1/finding-sources":                     {classSystem, "finding source catalog"},
	"/api/v1/threat-intel":                        {classSystem, "global EPSS/KEV feeds"},
	"/api/v1/threat-actors":                       {classSystem, "threat actor catalog"},
	"/api/v1/vulnerabilities":                     {classSystem, "global CVE catalog (no tenant data)"},
	"POST /api/v1/validation/evidence":            {classSystem, "sensor evidence upload (sensor key)"},

	// --- config ----------------------------------------------------------------
	"/api/v1/tenants":                              {classConfig, "organization administration (team roles)"},
	"/api/v1/organization":                         {classConfig, "organization settings"},
	"/api/v1/roles":                                {classConfig, "roles"},
	"/api/v1/service-accounts":                     {classConfig, "service accounts (organization identities for integrations)"},
	"/api/v1/groups":                               {classConfig, "access groups: membership and scope administration (D13 cap)"},
	"/api/v1/scim-tokens":                          {classConfig, "SCIM tokens"},
	"/api/v1/api-keys":                             {classConfig, "API keys"},
	"/api/v1/audit-logs":                           {classConfig, "audit log (admin)"},
	"/api/v1/integrations":                         {classConfig, "integrations; delivery history is channel-manager only (L-03)"},
	"/api/v1/import-mappings":                      {classConfig, "organization import mappings (RFC-126); preview maps an uploaded sample and reads no stored finding or asset"},
	"/api/v1/integrations/{id}/scans/run":          {classScoped, "scans assets by id through a connector: an asset outside the caller's data scope answers 404 (act scope)"},
	"/api/v1/notification-outbox":                  {classConfig, "delivery queue, channel-manager only (L-03)"},
	"/api/v1/scope":                                {classConfig, "scope targets, exclusions (two-person, L-07) and schedules"},
	"POST /api/v1/scope/exclusions/bulk/preview$":  {classScoped, "counts and names only the caller's visible inventory assets (research/124)"},
	"/api/v1/programs":                             {classScoped, "bug-bounty programs (RFC-065): a caller sees only programs whose group has them unless full-data; another program is 404"},
	"GET /api/v1/scope/stats":                      {classScoped, "inventory coverage counted in SQL over the caller's data scope (research/53 S-3)"},
	"POST /api/v1/scope/targets/bulk/preview":      {classScoped, "counts only the caller's visible inventory assets a change of the chosen entries moves, in SQL over the data scope"},
	"POST /api/v1/scope/targets/preview":           {classScoped, "names an entry would confirm, counted over the caller's data scope (RFC-054 §4.3)"},
	"GET /api/v1/scope/provider-addresses":         {classScoped, "scope entries (tenant configuration) plus person-confirmed addresses read with an SQL data-scope condition (research/531)"},
	"/api/v1/ci/settings":                          {classConfig, "CI settings: tenant configuration (RFC-051)"},
	"/api/v1/ci/scm-apps":                          {classConfig, "code-host app installations the organization bound for CI checks and comments: tenant configuration (RFC-077)"},
	"/api/v1/ci/trust-refusals":                    {classConfig, "refused CI token exchanges from the audit log: CI trust administration (scans:ci:write), RFC-051"},
	"/api/v1/ci/trust-configs":                     {classConfig, "CI trust configurations: tenant configuration (RFC-051)"},
	"/api/v1/ci/trust-refusals/unverified":         {classConfig, "CI tokens refused before verification, per issuer: CI trust administration (scans:ci:write)"},
	"/api/v1/ci/gate-policies":                     {classScoped, "CI gate policies: a repository policy is listed and managed only for a repository in the caller's data scope (404 otherwise); organization and business unit policies are changed only with an unrestricted scope (RFC-051)"},
	"/api/v1/ci/gate-overrides":                    {classScoped, "break-glass overrides: listed and created only on repositories in the caller's data scope, 404 otherwise (RFC-051)"},
	"/api/v1/ci/gate-settings":                     {classScoped, "a repository's effective CI gate settings: only for a repository in the caller's data scope, 404 otherwise (RFC-096)"},
	"/api/v1/ci/gate-baselines":                    {classScoped, "a repository's CI gate baseline: read, recorded and removed only for a repository in the caller's data scope, 404 otherwise (RFC-051)"},
	"/api/v1/ci/runs":                              {classScoped, "CI runs: SQL data-scope condition on the repository asset; by id out of scope is 404 (RFC-051)"},
	"/api/v1/ci/code-scanning/settings":            {classConfig, "code scanning template: tenant configuration (RFC-091)"},
	"/api/v1/ci/code-scanning/repositories":        {classScoped, "code scanning: repositories listed with an SQL data-scope condition; by id out of scope is 404 (RFC-091)"},
	"/api/v1/emerging-threats":                     {classScoped, "emerging-threat alerts: listed and read only when an asset of the alert is in the caller's data scope (404 otherwise), counts, assets and findings in scope; not affected needs every asset in scope (RFC-117)"},
	"/api/v1/ci/coverage":                          {classScoped, "CI coverage: repositories listed and marked only within the caller's data scope, 404 otherwise (RFC-051)"},
	"/api/v1/ci/pipelines":                         {classScoped, "CI pipelines: SQL data-scope condition on the repository asset; by id out of scope is 404 (RFC-051)"},
	"/api/v1/ci/oidc/exchange":                     {classSystem, "CI token exchange: the CI provider's OIDC token is the credential (RFC-051)"},
	"/hooks/jira-integrations":                     {classSystem, "inbound Jira webhook: the integration named in the URL and its own HMAC secret decide the one tenant"},
	"/hooks/github-integrations":                   {classSystem, "inbound GitHub webhook: the integration named in the URL and its own HMAC secret decide the one tenant"},
	"/api/v1/hooks/github-app":                     {classSystem, "GitHub App webhook: HMAC-verified installation status events (RFC-077)"},
	"POST /api/v1/ci/runs/{id}/results":            {classSystem, "CI run token: write to the run's repository only (RFC-051)"},
	"GET /api/v1/ci/runs/{id}/results/{report_id}": {classSystem, "CI run token: the state of the run's own upload; another run's upload is 404 (RFC-051, RFC-122)"},
	"POST /api/v1/ci/runs/{id}/baseline-diff":      {classSystem, "CI run token: the run's repository only (RFC-051)"},
	"POST /api/v1/ci/runs/{id}/evaluate":           {classSystem, "CI run token: the run's own verdict (RFC-051)"},
	"/api/v1/sensors":                              {classConfig, "sensor management; host details, quarantined results and config reports are owner/admin only"},
	"/api/v1/sensor-pairings":                      {classConfig, "sensor pairing (RFC-052): a pending request has no tenant until approved; the approver's tenant binds it"},
	"/api/v1/scan-zones":                           {classConfig, "scan zones"},
	"/api/v1/proxy-pools":                          {classConfig, "proxy pools for sensor scan traffic: tenant configuration, no asset data; credentials never returned"},
	"/api/v1/tool-sources":                         {classConfig, "organization keys of third-party tool sources: tenant configuration, no asset data; keys never returned"},
	"/api/v1/wordlists":                            {classConfig, "organization DNS label lists for subdomain enumeration: tenant configuration, no asset data; the preview counts the tenant's own learned labels and reads no asset row it returns"},
	"/api/v1/content-rules":                        {classConfig, "organization detection rules (web fingerprints, sensitive information): tenant configuration, no asset data; the test runs a draft on a pasted sample and reads no stored row"},
	"/api/v1/scan-window-policies":                 {classConfig, "scan window policies (RFC-067): tenant dispatch configuration"},
	"/api/v1/lifecycle-sub-statuses":               {classConfig, "finding sub-status catalog (RFC-110): tenant configuration, no finding data"},
	"/api/v1/lifecycles":                           {classConfig, "finding lifecycle schemes and versions (RFC-110): tenant configuration, no finding data"},
	"POST /api/v1/scan-window-policies/preview":    {classScoped, "assets a draft policy selects, listed only within the caller's data scope (RFC-067)"},
	"/api/v1/scan-windows":                         {classScoped, "scan window decisions: an asset id out of the caller's data scope is 404; free-text targets return only window decisions (RFC-067)"},
	"/api/v1/scan-window-overrides":                {classConfig, "scan window overrides (RFC-067): tenant dispatch configuration"},
	"/api/v1/scan-profiles":                        {classConfig, "scan profiles"},
	"/api/v1/scanner-templates":                    {classConfig, "scanner templates"},
	"/api/v1/content-sources":                      {classConfig, "rule sources: the organization's own sources and the offered platform sources (tenant-scoped repository reads)"},
	"/hooks/content-sources":                       {classSystem, "inbound rule source webhook: the source named in the URL and its own secret decide the one tenant; the call only queues a sync"},
	"/api/v1/platform-content-packs":               {classConfig, "platform content packs and channels (RFC-061): platform catalog, read-only, no tenant data"},
	"/api/v1/content-packs":                        {classConfig, "content packs (RFC-061): the tenant own templates, rules and wordlists"},
	"/api/v1/content":                              {classConfig, "content catalog (RFC-099): instance catalog and the organization's private packages, installs, requests"},
	// Not catalog data: the stats name the caller's own sensors and custom tools
	// (tenant-filtered in SQL; platform tools are the only shared rows, 23b SC-H1).
	"/api/v1/secret-store":          {classConfig, "scanner credentials"},
	"/api/v1/sla-policies":          {classConfig, "SLA policies"},
	"/api/v1/priority-rules":        {classConfig, "priority rules"},
	"/api/v1/assignment-rules":      {classConfig, "finding assignment rules"},
	"/api/v1/attacker-profiles":     {classConfig, "attacker profiles"},
	"/api/v1/compensating-controls": {classScoped, "linking assets or findings admits only ids in the caller's scope (404 otherwise); update, delete and test need every linked asset and finding in scope (403)"},
	"/api/v1/control-tests":         {classConfig, "compensating control tests"},
	"/api/v1/workflows":             {classConfig, "workflow definitions"},
	"/api/v1/compliance":            {classConfig, "framework and control catalog, assessments"},
	"/api/v1/scoping":               {classPartial, "asset, crown-jewel and business-unit asset counts follow the caller's scope; service and unit totals count only those visible to the reader (research/233 D4); configuration totals (boundary, profiles, threat models, cycles) are organization-wide counts with no ids"},

	// --- scoped ------------------------------------------------------------------
	"/api/v1/assets":   {classScoped, "route guard on /assets/{id}/**, list, stats and facets scoped (RFC-042 F10)"},
	"/api/v1/findings": {classScoped, "route guard on /findings/{id}/**, lists and bulk paths scoped"},
	"GET /api/v1/findings/{id}/closure-proposal":                {classScoped, "the finding is read first (404 out of scope); the proposal under the same eligibility and data scope as the list and the decision; no count of anything else"},
	"GET /api/v1/findings/{id}/identity":                        {classScoped, "route guard on the finding plus the GET /findings/{id} check; merged duplicates and their tools listed only when in the caller's scope (no count of the others); names only, never a key or value"},
	"GET /api/v1/findings/{id}/view":                            {classScoped, "route guard on the finding; the finding is read first and a refusal ends the view; every other part is answered by its own endpoint through the router with the caller's credentials (RFC-136)"},
	"GET /api/v1/findings/sources/retirements":                  {classScoped, "organization-wide: the service refuses a caller whose data scope is narrowed (FULL_DATA_ACCESS_REQUIRED), tenant-pinned (docs/architecture/source-retirement.md)"},
	"POST /api/v1/findings/sources/retirements/preview":         {classScoped, "counts of the whole organization's findings: refused for a narrowed data scope; sensor and integration must be the tenant's (404)"},
	"POST /api/v1/findings/sources/retirements":                 {classScoped, "archives findings of the whole organization: refused for a narrowed data scope; step-up; sensor and integration must be the tenant's (404)"},
	"GET /api/v1/findings/sources/retirements/{id}":             {classScoped, "refused for a narrowed data scope; another tenant's retirement is 404"},
	"POST /api/v1/findings/sources/retirements/{id}/reactivate": {classScoped, "restores findings of the whole organization: refused for a narrowed data scope; step-up; another tenant's retirement is 404"},
	"POST /api/v1/findings/imports":                             {classScoped, "runs with the uploader's rights: ingest Actor (in-scope assets only); closes only with coverage=full over asset ids all visible to the uploader (findings:status, findings:bulk_update, step-up); VEX documents applied to in-scope findings only"},
	"GET /api/v1/findings/imports":                              {classPartial, "receipt counts are organization-wide: only callers with the organization view (unrestricted scope or dashboards:org:view) list others' receipts; everyone else lists only their own uploads (RFC-122 §4)"},
	"GET /api/v1/findings/imports/{id}":                         {classPartial, "organization-wide counts behind the organization view, else only the caller's own upload (404); by_severity counts only findings in the caller's scope (RFC-122 §4)"},
	"GET /api/v1/findings/imports/{id}/result":                  {classPartial, "visible as the receipt (organization view, else only the caller's own upload, 404); the per-file results of that upload (RFC-122)"},
	"GET /api/v1/findings/imports/{id}/items":                   {classScoped, "receipt visible as for the detail; items on an asset filtered by the caller's data scope, items without an asset only for unrestricted callers; no evidence (RFC-122)"},
	"GET /api/v1/findings/imports/{id}/actions":                 {classScoped, "receipt visible as for the detail; rows filtered by the caller's data scope and pentest visibility (RFC-122 §4)"},
	"GET /api/v1/findings/{id}/imports":                         {classScoped, "datascope.AssertFinding first (404 out of scope); lists receipt ids, kinds and actions, no counts"},
	"GET /api/v1/findings/{id}/story":                           {classScoped, "read exactly as GET /findings/{id} (data scope, assignee, pentest campaign); the asset is one hidden step when outside the scope, ancestors outside it are hidden, runs/sensors/scope entries per scans:read, sensors:read, scope read (exploration.md)"},
	"/api/v1/exploration/summary":                               {classScoped, "organization-wide precomputed figures only for an unrestricted caller or a viewer of organization dashboards (ViewerScope); any other member gets live counts within their data scope (exploration.md, Rollups)"},
	"/api/v1/exploration/leads":                                 {classScoped, "every read and change goes through the lead's subject asset in the caller's data scope (repository leadScopeAsset + dataScopeCond; out of scope 404); opening reads the asset with GetAssetInCallerScope (exploration.md)"},
	"GET /api/v1/assets/{id}/story":                             {classScoped, "route guard + GetAssetInCallerScope (404 out of scope); ancestors outside the scope are hidden steps, runs and scope entries per scans:read and scope read (exploration.md)"},
	"GET /api/v1/findings/{id}/source-records":                  {classScoped, "GetFindingWithScope first (404 out of scope, pentest membership); the finding's per-source records, tenant-pinned joins; sensor shown with sensors:read only"},
	"GET /api/v1/findings/{id}/compliance-history":              {classScoped, "GetFindingWithScope first (404 out of scope, pentest membership); the history of the finding's own control on its asset, tenant-pinned"},
	"GET /api/v1/findings/compliance/benchmarks":                {classScoped, "posture rows filtered by the caller's data scope (ResolveStrict, fail closed) on their asset; tenant-pinned"},
	"GET /api/v1/findings/compliance/benchmarks/{key}/controls": {classScoped, "check states filtered by the caller's data scope (ResolveStrict, fail closed) on their asset; tenant-pinned"},
	"GET /api/v1/findings/compliance/benchmarks/{key}/assets":   {classScoped, "check states filtered by the caller's data scope (ResolveStrict, fail closed) on their asset; tenant-pinned"},
	"GET /api/v1/findings/{id}/sightings":                       {classScoped, "datascope.AssertFinding first (404 out of scope); the finding's sources, tenant-pinned joins; sensor shown with sensors:read only"},
	"POST /api/v1/findings/$":                                   {classScoped, "asset_id through AssertAssetRef (tenant + caller scope), branch bound to the asset (research 21b C1)"},
	"GET /api/v1/compliance/frameworks/{id}/controls":           {classScoped, "open mapped-finding counts filtered by the caller's data scope (ResolveStrict, fail closed), left out without findings:read and compliance:mappings:read"},
	"GET /api/v1/compliance/controls/{id}":                      {classScoped, "open mapped-finding counts filtered by the caller's data scope (ResolveStrict, fail closed), left out without findings:read and compliance:mappings:read"},
	"GET /api/v1/compliance/assessments":                        {classScoped, "open mapped-finding counts filtered by the caller's data scope (ResolveStrict, fail closed), left out without findings:read and compliance:mappings:read"},
	"POST /api/v1/compliance/controls/{id}/assess":              {classScoped, "open mapped-finding counts filtered by the caller's data scope (ResolveStrict, fail closed), left out without findings:read and compliance:mappings:read"},
	"/api/v1/compliance/findings":                               {classScoped, "route guard on /compliance/findings/{id}/**"},
	"/api/v1/verification-checklists":                           {classScoped, "route guard on the finding id"},
	"/api/v1/comments":                                          {classScoped, "comment resolved to its finding, finding scope applies"},
	"/api/v1/exposures":                                         {classScoped, "exposure service scope; POST / checks asset_id with AssertAssetRef (research 21b C3)"},
	"POST /api/v1/exposures/ingest":                             {classScoped, "each item's asset ref goes through FilterAssetRefs and asset-less items need an unrestricted caller; an out-of-scope exposure is never overwritten (TestAuthz170F3_ExposureIngest_ScopedMemberCannotTouchOutOfScope)"},
	"/api/v1/components":                                        {classScoped, "component service scope (L-10)"},
	"/api/v1/vex-statements":                                    {classScoped, "vex service: asset-bound statements need the asset in scope, statements for every asset need full data access to write and an in-scope link to read"},
	"/api/v1/repositories":                                      {classScoped, "repository must be in scope (L-10)"},
	"/api/v1/relationships":                                     {classScoped, "both ends in scope"},
	"/api/v1/api-specs":                                         {classScoped, "by-id reads assert the origin asset of the description (RFC-056)"},
	"/api/v1/web-path-patterns":                                 {classScoped, "grouped over the caller-scoped endpoint filter; never across tenants (RFC-056)"},
	"/api/v1/web-origins":                                       {classScoped, "grouped over the caller-scoped endpoint filter (RFC-056)"},
	"/api/v1/web-endpoint-events":                               {classScoped, "filter compiled with the caller data scope on the origin asset (RFC-056)"},
	"/api/v1/web-path-catalog":                                  {classConfig, "platform-curated catalog, the same for every tenant (RFC-056)"},
	"/api/v1/web-endpoints":                                     {classScoped, "filter compiled with the caller data scope on the origin asset; by-id reads assert the origin (RFC-056)"},
	"/api/v1/state-history":                                     {classScoped, "state history handler scope"},
	"/api/v1/threat-models":                                     {classScoped, "threat model scope (L-10)"},
	"/api/v1/vulnerabilities/{id}/affected-assets":              {classScoped, "affected assets filtered"},
	"/api/v1/vulnerabilities/cve/{cveId}/affected-assets":       {classScoped, "affected assets filtered"},
	"/api/v1/vulnerability-exposures/":                          {classScoped, "the findings list's compiled filter; software and alert reads scoped by asset"},
	"/api/v1/notifications":                                     {classScoped, "per-recipient scope on finding and asset notices"},
	"/api/v1/assistant/status":                                  {classConfig, "whether the organization has the assistant on, and why not; no rows"},
	"/api/v1/assistant/conversations":                           {classSeparate, "the caller's own assistant conversations (titles and dates), tenant+user from the session; no other person's rows, administrators included"},
	"/api/v1/ws":                                                {classScoped, "finding and triage channels need the finding in scope"},
	"/api/v1/mcp":                                               {classScoped, "each tool runs as the key's user (API keys never get full data)"},

	// --- partial -------------------------------------------------------------------
	"/api/v1/asset-groups":                                 {classScoped, "a restricted reader sees only the groups holding an asset in their scope or named by their team's scope rule (research/233 D4): list, search, stats and totals; any other id 404s, members and findings too; counts, risk and finding_count follow the reader (L-18); owner email full-data only"},
	"/api/v1/attack-surface/exposures":                     {classScoped, "Exposure Items view: filterspec.Compile adds the tenant and the asset data scope; exposures without an asset reach unrestricted callers only (TestExposureItems_DataScopeAndTenant_DB)"},
	"/api/v1/attack-surface":                               {classPartial, "chains dropped unless every hop is in scope; stats counts, breakdown and average risk and the chain summary follow the scope; the attack-path summary stays an organization-wide count with no ids"},
	"/api/v1/attack-surface/discovery":                     {classScoped, "organization-wide coverage work counts and actions: refused (403) to a caller whose data scope is restricted; unrestricted callers only"},
	"/api/v1/easm":                                         {classPartial, "summary scoped; candidates are tenant discovery output"},
	"/api/v1/easm/page-monitoring":                         {classScoped, "watches, changes and suggestions filtered by the data scope of the watch's web service; by id 404"},
	"/api/v1/business-services":                            {classScoped, "a restricted reader sees only the services linking an asset in their scope (research/233 D4): list and total; any other id 404s, reads and writes; asset links scoped (L-10); update and delete need every linked asset in scope (403); asset_count counts only in-scope links; owner email full-data only"},
	"/api/v1/business-units":                               {classScoped, "a restricted reader sees only the units holding an asset in their scope, or above one that does (research/233 D4): list, search and total; any other id 404s; asset links scoped (L-10); rollup counters count only in-scope assets; owner email full-data only"},
	"/api/v1/ctem-cycles":                                  {classPartial, "scope snapshot scoped (L-10); cycle metrics are tenant-wide counts"},
	"POST /api/v1/ai-work/runs/{id}/undo":                  {classScoped, "only changes the caller's own AI application made in the caller's organization (else 404); every finding is read again with the caller's rights and data scope before it is changed (out of scope answers not_found); tenant-pinned"},
	"/api/v1/approvals":                                    {classScoped, "approvals by id and the list: SQL data-scope condition on the finding asset; total and status counts scoped too; group exceptions (batches) are listed, read and decided (approve, reject, sole-member self-approve, leave one member out) only with every member finding in scope (RFC-111); bulk approve/reject decide each id through its single path, an out-of-scope id answers not_found"},
	"/api/v1/remediation":                                  {classScoped, "resolve scoped; campaign counts, filter references and risk fields follow the reader (L-18, research 24; B10, research 156); tasks are seen through in-scope findings and changed only with every finding in scope; owner candidates are counts only, computed against each candidate's own scope (research 217 D25); tasks from a query run the query as the caller, or as the stored owner with their current scope (RFC-098)"},
	"/api/v1/organization/dashboards":                      {classConfig, "organization dashboard layouts, no asset data (docs/architecture/dashboards.md): dashboards:org:view plus the dashboard's audience to read, dashboards:org:manage to change"},
	"/api/v1/organization/settings/dashboards":             {classConfig, "organization dashboard defaults (default refresh schedule, refresh floor)"},
	"/api/v1/organization/settings/branch-state":           {classConfig, "organization display threshold for a finding's per-branch state (days an open occurrence stays current); no asset data"},
	"/api/v1/organization/settings/credentials":            {classConfig, "organization leaked-credential policy (whether imported secret values are kept); owner or administrator only"},
	"/api/v1/organization/settings/ai/access":              {classConfig, "the people and groups that can use AI (names, e-mail addresses, group names), no asset data; ai:access:manage only"},
	"/api/v1/organization/settings/ai/access/candidates":   {classConfig, "members and groups to choose from (names, e-mail addresses, group names), no asset data; ai:access:manage only"},
	"/api/v1/organization/settings/ai/access/not-listed":   {classConfig, "members not on the list of who can use AI (names, e-mail addresses), no asset data; ai:access:manage only"},
	"/api/v1/organization/settings/ai/access/recent-users": {classConfig, "members who used AI in the last 30 days and cannot now (names, e-mail addresses), no asset data; ai:access:manage only"},
	"/api/v1/me/ai-access":                                 {classConfig, "whether the caller may use AI and up to three names of owners or administrators who can give it; no asset data"},
	"/api/v1/organization/settings/ai/masking/preview":     {classScoped, "reads one finding under the caller's data scope and pentest campaign rules (GetFindingWithScope) and returns it masked; owner or administrator only"},
	"/api/v1/dashboard-data":                               {classConfig, "owner/admin only: status of the organization's derived dashboard facts (times and counts, no rows) and the once-per-hour rebuild request"},
	"/api/v1/dashboard":                                    {classScoped, "counts, velocity, data quality, process metrics and the executive summary follow the viewer (countScope, D6); the risk-trend history and the program metrics are organization-wide and a restricted viewer needs dashboards:org:view (empty / 403 otherwise)"},

	// --- separate ------------------------------------------------------------------
	"/api/v1/pentest":                     {classSeparate, "campaign membership (D5 engagement scope is P2)"},
	"/api/v1/campaigns":                   {classSeparate, "campaigns of every kind: Test rows by campaign membership (as /api/v1/pentest), Fix rows and their counts by the reader's scope (as /api/v1/remediation)"},
	"/api/v1/pentest/report-templates":    {classConfig, "organization report templates: tenant settings, no asset data (RFC-076)"},
	"/api/v1/pentest/checklist-templates": {classConfig, "organization methodology checklist templates: tenant settings, no asset data (RFC-087)"},
	"/api/v1/attachments":                 {classSeparate, "pentest and finding evidence; campaign membership"},

	// --- gap -----------------------------------------------------------------------
	"/api/v1/credentials":                                {classScoped, "leaks on in-scope assets; asset-less leaks: unrestricted callers only (L-10)"},
	"GET /api/v1/groups/{groupId}/assets":                {classScoped, "only the group's assets in the caller's scope (L-10)"},
	"/api/v1/scans":                                      {classGap, "L-06 (scan reads and targets; D9)"},
	"GET /api/v1/scans/capabilities":                     {classConfig, "the caller's own organization: whether it may scan above passive (one flag, no scan or asset data)"},
	"/api/v1/scan-approvals":                             {classGap, "L-06 (scan approval requests carry the scan definition and targets, as scan reads; D9)"},
	"/api/v1/organization/settings/scan-governance/test": {classGap, "L-06 (the rule tester evaluates the organization's scans, as scan reads; owner or administrator only; D9)"},
	"/api/v1/commands":                                   {classGap, "L-06 (scan and collect command targets, as scan reads; D9). A command about a finding (analyze, retest, validate) lists its payload and result, and its logs, only to a caller who may read that finding"},
	"/api/v1/scan-workflows":                             {classGap, "L-06 (scan workflow reads)"},
	"POST /api/v1/scan-workflows/verify":                 {classConfig, "draft graph check against the capability catalog; reads no asset or finding data"},
	"/api/v1/scan-runs":                                  {classGap, "L-06 (run reads)"},
	"/api/v1/workflow-runs":                              {classScoped, "a run about a finding or asset outside the caller's data scope is not listed and answers 404 (automations.md, run reads follow the scope)"},
	"/api/v1/iocs":                                       {classGap, "§1.3 IOC matches (L-18)"},
	"/api/v1/suppressions":                               {classScoped, "an asset-bound rule needs its asset in the caller's scope to be read, edited, approved or deleted, and the list leaves out the others; an organization-wide rule needs full data access to create, edit, approve or delete"},
	"GET /api/v1/suppressions/{id}/preview":              {classPartial, "organization-wide count of open findings an approval would close; the approval applies organization-wide, so only approvers (findings:suppressions:approve) see it (authorization-matrix.md)"},
	"/api/v1/reports":                                    {classScoped, "scheduled reports render with the creator's data scope; recipients are limited to members and allowed domains"},
	"/api/v1/simulations":                                {classGap, "§1.3 validation and simulation"},
	"/api/v1/validation":                                 {classGap, "§1.3 validation coverage"},
}

// lookupDataSurface returns the registry entry whose path prefix is the
// longest one matching the route; a method-specific key beats a generic key
// with the same prefix.
func lookupDataSurface(method, path string) (string, dataSurface, bool) {
	bestKey, bestLen, bestMethod := "", -1, false
	var found dataSurface
	for key, s := range dataSurfaceRegistry {
		prefix, specific := key, false
		if m, rest, ok := strings.Cut(key, " "); ok {
			if m != method {
				continue
			}
			prefix, specific = rest, true
		}
		if exact, ok := strings.CutSuffix(prefix, "$"); ok {
			// A key ending in "$" names exactly one route, not a subtree
			// (POST /findings/ must not also classify POST /findings/search).
			if path != exact {
				continue
			}
			prefix = exact
		} else if !strings.HasPrefix(path, prefix) {
			continue
		}
		if len(prefix) > bestLen || (len(prefix) == bestLen && specific && !bestMethod) {
			bestKey, bestLen, bestMethod, found = key, len(prefix), specific, s
		}
	}
	return bestKey, found, bestKey != ""
}

func TestEveryRouteHasADataScopeClass(t *testing.T) {
	routes := parseRoutes(t)
	used := map[string]bool{}
	var missing []string
	counts := map[dataScopeClass]int{}
	for _, r := range routes {
		key, s, ok := lookupDataSurface(r.method, r.path)
		if !ok {
			missing = append(missing, r.method+" "+r.path+"  ("+r.pos+")")
			continue
		}
		used[key] = true
		counts[s.class]++
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("a route was added: update "+registryFile+": routes with no data-scope class: classify each in dataSurfaceRegistry "+
			"(scoped, partial, gap with its research id, separate, config or system):\n  %s",
			strings.Join(missing, "\n  "))
	}

	var stale, untracked []string
	for key, s := range dataSurfaceRegistry {
		if !used[key] {
			stale = append(stale, key)
		}
		if s.class == classGap && !strings.Contains(s.note, "L-") && !strings.Contains(s.note, "§") {
			untracked = append(untracked, key)
		}
	}
	sort.Strings(stale)
	sort.Strings(untracked)
	if len(stale) > 0 {
		t.Errorf("a route was removed or renamed: update "+registryFile+": registry entries that match no route (remove or fix them):\n  %s", strings.Join(stale, "\n  "))
	}
	if len(untracked) > 0 {
		t.Errorf("update "+registryFile+": gap entries must cite the research finding that tracks them (L-xx or §):\n  %s", strings.Join(untracked, "\n  "))
	}
	t.Logf("data-scope classes: %v", counts)
}

// The longest match wins, so an exception inside a module overrides it.
func TestDataSurfaceLookup_LongestPrefixWins(t *testing.T) {
	cases := map[string]dataScopeClass{
		"GET /api/v1/vulnerabilities/":                         classSystem,
		"GET /api/v1/vulnerabilities/{id}/affected-assets":     classScoped,
		"GET /api/v1/vulnerability-exposures/{vuln_id}/assets": classScoped,
		"GET /api/v1/vulnerability-exposures/":                 classScoped,
		"GET /api/v1/groups/{groupId}/assets":                  classScoped,
		"POST /api/v1/groups/{groupId}/assets":                 classConfig,
		"GET /api/v1/compliance/findings/{findingId}/controls": classScoped,
		"GET /api/v1/compliance/frameworks/":                   classConfig,
		"POST /api/v1/findings/":                               classScoped,
		"POST /api/v1/findings/search":                         classScoped,
		"GET /api/v1/findings/{id}/identity":                   classScoped,
	}
	// An exact key classifies only its own path.
	if key, _, _ := lookupDataSurface("POST", "/api/v1/findings/search"); key == "POST /api/v1/findings/$" {
		t.Errorf("the exact key POST /api/v1/findings/$ matched POST /api/v1/findings/search")
	}
	for route, want := range cases {
		method, path, _ := strings.Cut(route, " ")
		_, got, ok := lookupDataSurface(method, path)
		if !ok || got.class != want {
			t.Errorf("%s: class %q, want %q", route, got.class, want)
		}
	}
}

// A route under a root nobody classified has no class, so the gate fails.
func TestDataSurfaceLookup_UnknownRouteIsUnclassified(t *testing.T) {
	if key, _, ok := lookupDataSurface("GET", "/api/v1/brand-new-surface/{id}"); ok {
		t.Errorf("an unregistered route matched %q; the gate would not catch it", key)
	}
}
