package routes

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// adminWriteClass says how one console write is confirmed.
type adminWriteClass string

const (
	// stepUpRoute: the route-level step-up (RequireAdminStepUp).
	stepUpRoute adminWriteClass = "step-up"
	// routine: an operational write that changes no identity, privilege or
	// platform trust. Role-gated and audited; the reason says why no step-up.
	routine adminWriteClass = "routine"
	// signIn: the console's own sign-in steps (no session yet).
	signIn adminWriteClass = "sign-in"
)

// adminWriteInventory classifies every state-changing console route. A new
// admin write route fails TestAdminWriteRoutesClassified until it is listed
// here; every identity, privilege or platform-trust change must be
// stepUpRoute.
var adminWriteInventory = map[string]struct {
	class adminWriteClass
	why   string
}{
	// Sign-in steps: before a console session exists.
	"POST /api/v1/admin/auth/login":                         {signIn, "first step of the console sign-in"},
	"POST /api/v1/admin/auth/mfa":                           {signIn, "the TOTP step of the sign-in"},
	"POST /api/v1/admin/auth/logout":                        {signIn, "ends the caller's own session"},
	"POST /api/v1/admin/auth/password":                      {signIn, "needs the current password"},
	"POST /api/v1/admin/auth/elevate":                       {stepUpRoute, "elevates the session's role"},
	"POST /api/v1/admin/users/{id}/platform-roles":          {stepUpRoute, "gives an administrator a platform role"},
	"DELETE /api/v1/admin/users/{id}/platform-roles/{role}": {stepUpRoute, "takes a platform role"},
	"DELETE /api/v1/admin/auth/elevate":                     {routine, "drops the session back to read-only"},
	"POST /api/v1/admin/auth/idp/start":                     {signIn, "platform identity provider sign-in"},
	"POST /api/v1/admin/auth/idp/callback":                  {signIn, "platform identity provider sign-in"},
	"POST /api/v1/admin/auth/webauthn/session/options":      {signIn, "the security-key step of the sign-in"},
	"POST /api/v1/admin/auth/webauthn/session":              {signIn, "the security-key step of the sign-in"},
	"POST /api/v1/admin/auth/recovery":                      {signIn, "the recovery-code step of the sign-in"},
	"POST /api/v1/admin/auth/step-up/webauthn/options":      {signIn, "opens a step-up assertion for the caller's own session"},
	"POST /api/v1/admin/auth/step-up/webauthn":              {signIn, "is the step-up itself (security key)"},

	// The caller's own console factors.
	"POST /api/v1/admin/auth/webauthn/credentials/options": {stepUpRoute, "adds a sign-in factor"},
	"POST /api/v1/admin/auth/webauthn/credentials":         {routine, "completes the ceremony its step-up options call opened in this session (single use)"},
	"PATCH /api/v1/admin/auth/webauthn/credentials/{id}":   {stepUpRoute, "renames the caller's own key"},
	"DELETE /api/v1/admin/auth/webauthn/credentials/{id}":  {stepUpRoute, "removes a sign-in factor"},
	"POST /api/v1/admin/auth/recovery-codes":               {stepUpRoute, "replaces the caller's recovery codes"},
	"PUT /api/v1/admin/settings/console-mfa/":              {stepUpRoute, "who may sign in to the console, and how"},

	// Support access: opening a support session reads an organization's data
	// under its grant; ending one only reduces access.
	"POST /api/v1/admin/support/grants/{grant_id}/sessions": {stepUpRoute, "opens read access to an organization's data (its grant)"},
	"DELETE /api/v1/admin/support/sessions/{session_id}":    {routine, "ends the caller's own support session; audited in both logs"},

	// Identity and privilege of administrators.
	"POST /api/v1/admin/administrators/":                         {stepUpRoute, "creates an administrator"},
	"POST /api/v1/admin/administrators/promotions":               {stepUpRoute, "asks an existing account to become an administrator"},
	"DELETE /api/v1/admin/administrators/promotions/{id}":        {stepUpRoute, "withdraws a promotion"},
	"POST /api/v1/admin/approvals/":                              {stepUpRoute, "asks another super admin to approve a protected action"},
	"POST /api/v1/admin/approvals/{id}/approve":                  {stepUpRoute, "approves another super admin's protected action (fresh step-up)"},
	"POST /api/v1/admin/approvals/{id}/reject":                   {stepUpRoute, "refuses another super admin's request"},
	"POST /api/v1/admin/approvals/{id}/cancel":                   {routine, "withdraws the caller's own request; only lowers privilege, critical audit"},
	"PATCH /api/v1/admin/users/{id}":                             {stepUpRoute, "changes an administrator's role or state"},
	"DELETE /api/v1/admin/users/{id}":                            {stepUpRoute, "deletes an administrator"},
	"POST /api/v1/admin/users/{id}/reset-credentials":            {stepUpRoute, "resets an administrator's sign-in"},
	"POST /api/v1/admin/users/{id}/break-glass-test":             {stepUpRoute, "records a break-glass test"},
	"DELETE /api/v1/admin/users/{id}/idp-binding":                {stepUpRoute, "unbinds an administrator from the identity provider"},
	"PUT /api/v1/admin/platform-idp/":                            {stepUpRoute, "who may sign in to the console"},
	"DELETE /api/v1/admin/platform-idp/":                         {stepUpRoute, "who may sign in to the console"},
	"DELETE /api/v1/admin/console-sessions/{console_session_id}": {stepUpRoute, "ends an administrator's session"},

	// Organizations: creation, owners, sign-in trust.
	"POST /api/v1/admin/tenants/":                                            {stepUpRoute, "creates an organization"},
	"POST /api/v1/admin/access-requests/{id}/approve":                        {stepUpRoute, "creates an organization and its owner"},
	"POST /api/v1/admin/tenants/{tenantId}/users":                            {stepUpRoute, "creates or recovers an organization owner"},
	"POST /api/v1/admin/platform-users/{user_id}/setup-link":                 {stepUpRoute, "hands over a new owner's set-password link"},
	"POST /api/v1/admin/platform-users/{user_id}/owner-email":                {stepUpRoute, "replaces a pending owner's email and hands over a new set-password link"},
	"POST /api/v1/admin/tenants/{tenantId}/owner-invitation/resend":          {stepUpRoute, "sends an ownership invitation again"},
	"DELETE /api/v1/admin/tenants/{tenantId}/owner-invitation":               {stepUpRoute, "withdraws an ownership invitation"},
	"PUT /api/v1/admin/tenants/{tenantId}/sso/enforcement":                   {stepUpRoute, "organization sign-in trust"},
	"PUT /api/v1/admin/tenants/{tenantId}/sso/saml":                          {stepUpRoute, "organization sign-in trust"},
	"DELETE /api/v1/admin/tenants/{tenantId}/sso/saml":                       {stepUpRoute, "organization sign-in trust"},
	"POST /api/v1/admin/tenants/{tenantId}/sso/saml/idp-metadata":            {stepUpRoute, "organization sign-in trust"},
	"POST /api/v1/admin/tenants/{tenantId}/sso/saml/address":                 {stepUpRoute, "organization sign-in trust"},
	"POST /api/v1/admin/tenants/{tenantId}/sso/saml-tests":                   {routine, "a sign-in test changes no configuration and signs no one in; audited"},
	"POST /api/v1/admin/tenants/{tenantId}/sso/identity-provider-tests":      {routine, "a sign-in test changes no configuration and signs no one in; audited"},
	"POST /api/v1/admin/tenants/{tenantId}/sso/entra-directory":              {routine, "a lookup of a public document; changes nothing; audited"},
	"POST /api/v1/admin/tenants/{tenantId}/sso/identity-providers":           {stepUpRoute, "organization sign-in trust"},
	"PUT /api/v1/admin/tenants/{tenantId}/sso/identity-providers/{id}":       {stepUpRoute, "organization sign-in trust"},
	"DELETE /api/v1/admin/tenants/{tenantId}/sso/identity-providers/{id}":    {stepUpRoute, "organization sign-in trust"},
	"POST /api/v1/admin/tenants/{tenantId}/sso/verified-domains":             {stepUpRoute, "organization sign-in trust"},
	"POST /api/v1/admin/tenants/{tenantId}/sso/verified-domains/{id}/verify": {stepUpRoute, "organization sign-in trust"},
	"DELETE /api/v1/admin/tenants/{tenantId}/sso/verified-domains/{id}":      {stepUpRoute, "organization sign-in trust"},
	"PATCH /api/v1/admin/tenants/{tenantId}/sso/verified-domains/{id}":       {stepUpRoute, "organization sign-in trust (JIT)"},
	"POST /api/v1/admin/tenants/{tenantId}/audit-chain/rebaseline":           {stepUpRoute, "re-signs an organization's audit chain"},
	"PUT /api/v1/admin/tenants/{tenantId}/scan-approval-policy":              {stepUpRoute, "scan governance of an organization"},
	"PUT /api/v1/admin/tenants/{tenantId}/shared-sensors":                    {stepUpRoute, "whether an organization's scans may run on shared sensors"},
	"PUT /api/v1/admin/tenants/{tenantId}/modules/{module_id}/deny":          {stepUpRoute, "module entitlement"},
	"POST /api/v1/admin/tenants/{tenantId}/suspend":                          {stepUpRoute, "cuts every credential of the organization; fresh code, reason, critical audit"},
	"POST /api/v1/admin/tenants/{tenantId}/unsuspend":                        {stepUpRoute, "restores every credential of the organization; fresh code, reason, critical audit"},
	"POST /api/v1/admin/tenants/{tenantId}/purge":                            {stepUpRoute, "deletes the organization now; fresh code, reason, critical audit"},
	"DELETE /api/v1/admin/tenants/{tenantId}/modules/{module_id}/deny":       {stepUpRoute, "module entitlement"},
	"PUT /api/v1/admin/tenants/{tenantId}/ai-budget":                         {stepUpRoute, "more tokens cost money, and fewer stop the AI work"},
	"DELETE /api/v1/admin/tenants/{tenantId}/ai-budget":                      {stepUpRoute, "the default can be more than what was set"},
	"PUT /api/v1/admin/tenants/{tenantId}/limits/{key}":                      {stepUpRoute, "a limit of 0 freezes the organization"},
	"DELETE /api/v1/admin/tenants/{tenantId}/limits/{key}":                   {stepUpRoute, "removing a limit lifts an abuse control"},
	"PUT /api/v1/admin/tenants/{tenantId}/idle/policy":                       {stepUpRoute, "can put an organization in read-only mode"},
	"POST /api/v1/admin/access-requests/{id}/reject":                         {routine, "refuses a request; nothing is created"},

	// Turning a sign-in connection off at once.
	"POST /api/v1/admin/tenants/{tenantId}/sso/lock":                                 {stepUpRoute, "ends sessions and stops every change of a sign-in connection; fresh code, reason, critical audit"},
	"POST /api/v1/admin/tenants/{tenantId}/sso/unlock":                               {stepUpRoute, "lets owners change sign-in connections again; fresh code, reason, critical audit"},
	"POST /api/v1/admin/tenants/{tenantId}/sso/connections/{connection_id}/turn-off": {stepUpRoute, "ends sessions and stops a sign-in connection; fresh code, reason, critical audit"},

	// Platform settings and trust.
	"PUT /api/v1/admin/settings/signup/":                                     {stepUpRoute, "sign-up mode"},
	"PUT /api/v1/admin/settings/email/":                                      {stepUpRoute, "platform mail relay: receives password-reset mail (fresh)"},
	"POST /api/v1/admin/settings/email/test":                                 {routine, "sends a test to the caller's own address"},
	"PUT /api/v1/admin/settings/legal/":                                      {stepUpRoute, "legal pages"},
	"PUT /api/v1/admin/settings/captcha/":                                    {stepUpRoute, "abuse controls of sign-up and every sign-in (fresh)"},
	"POST /api/v1/admin/settings/captcha/verify":                             {routine, "asks Turnstile about a secret; changes nothing"},
	"PUT /api/v1/admin/settings/region/":                                     {stepUpRoute, "data residency of every new organization, once (fresh)"},
	"PUT /api/v1/admin/settings/feed-freshness/":                             {stepUpRoute, "how old the vulnerability data (and the KEV and EPSS a release carries) may be before it is out of date (fresh)"},
	"PUT /api/v1/admin/settings/storage-quota/":                              {stepUpRoute, "default storage quota of organizations"},
	"PUT /api/v1/admin/settings/feed-relay/":                                 {stepUpRoute, "whether every feed comes through a platform relay sensor (no outbound feed request), and which sensor relays"},
	"PUT /api/v1/admin/settings/scan-identification/":                        {stepUpRoute, "the User-Agent and headers every organization's scans send to targets"},
	"PUT /api/v1/admin/settings/auth-mfa/":                                   {stepUpRoute, "lowest two-factor requirement of every organization (fresh)"},
	"PUT /api/v1/admin/settings/organization-setup/":                         {stepUpRoute, "whether owners set up their organization's sign-in (fresh)"},
	"POST /api/v1/admin/settings/organization-setup/keep":                    {routine, "answers the question of an upgrade with the state it already has; opens nothing, refused once answered; audited"},
	"PUT /api/v1/admin/settings/scope-blocked-names/":                        {stepUpRoute, "government and military scope rule and the operator's blocked names (fresh)"},
	"POST /api/v1/admin/settings/scope-blocked-names/exceptions":             {stepUpRoute, "lets one organization scan a government or military name (fresh)"},
	"POST /api/v1/admin/settings/scope-blocked-names/exceptions/{id}/extend": {stepUpRoute, "keeps a government or military name open longer (fresh)"},
	"POST /api/v1/admin/settings/scope-blocked-names/exceptions/{id}/revoke": {stepUpRoute, "ends a scope name exception (fresh)"},
	"PUT /api/v1/admin/settings/email-relay/":                                {stepUpRoute, "whether organizations may send their own mail through their own relay (fresh)"},
	"PUT /api/v1/admin/settings/leaked-secret-storage/":                      {stepUpRoute, "whether organizations keep imported leaked secret values by default (fresh)"},
	"POST /api/v1/admin/settings/leaked-secret-storage/encrypt":              {stepUpRoute, "encrypts fields of old leaked accounts of every organization (fresh)"},
	"PUT /api/v1/admin/settings/private-destinations/":                       {stepUpRoute, "opens private network ranges to every organization's outbound requests (fresh)"},
	"PUT /api/v1/admin/settings/tenable-connector/":                          {stepUpRoute, "names the organization whose Tenable.sc keys go to the platform's connector (fresh)"},
	"PUT /api/v1/admin/settings/second-approval/":                            {stepUpRoute, "whether private network ranges and platform roles also need a second platform owner; turning it off is itself protected (fresh)"},
	"POST /api/v1/admin/settings/private-destinations/test":                  {routine, "resolves a host name and reports the guard's decision; connects to nothing, changes nothing"},
	"PUT /api/v1/admin/settings/outbound-connections/":                       {stepUpRoute, "routes every organization's outbound requests through a proxy or directly (fresh)"},
	"POST /api/v1/admin/settings/outbound-connections/test":                  {routine, "sends one request through the chosen route and reports how it went; changes nothing"},
	"PUT /api/v1/admin/settings/vulnfeed-sources/":                           {stepUpRoute, "where the vulnerability feed every organization uses is fetched from (fresh)"},
	"POST /api/v1/admin/settings/vulnfeed-sources/test":                      {routine, "fetches and verifies the feed's signed pointer; imports nothing, changes nothing"},
	"PUT /api/v1/admin/settings/alerts/":                                     {stepUpRoute, "where administrator alerts go (fresh)"},
	"POST /api/v1/admin/settings/alerts/test":                                {routine, "sends a test alert to the stored webhook; changes nothing"},
	"POST /api/v1/admin/alert-destinations/{id}/test":                        {routine, "sends a test message to a stored destination; changes nothing but its last result; audited"},
	"POST /api/v1/admin/alert-destinations/{id}/seen":                        {routine, "says whether a test message was seen; changes no address and stops no alert; audited"},
	"PUT /api/v1/admin/settings/ai/":                                         {stepUpRoute, "platform AI provider and key: cost and subprocessor (fresh)"},
	"PUT /api/v1/admin/settings/social-login-providers/{provider}":           {stepUpRoute, "who can start a sign-in: social login client and secret (fresh)"},
	"POST /api/v1/admin/settings/social-login-providers/{provider}/test":     {routine, "asks the provider's token endpoint about a client; changes nothing"},
	"DELETE /api/v1/admin/settings/ai/internal":                              {stepUpRoute, "removes the mark of the platform AI model as internal (fresh)"},
	"PUT /api/v1/admin/settings/ai/internal":                                 {stepUpRoute, "lets organizations choose to send the platform AI model real data (fresh)"},
	"PUT /api/v1/admin/settings/ai/org-policy":                               {stepUpRoute, "whether organizations may use their own AI provider (fresh)"},
	"POST /api/v1/admin/settings/ai/test":                                    {stepUpRoute, "one short question to a typed address, which can be a private one; changes nothing"},
	"PUT /api/v1/admin/settings/limits/":                                     {stepUpRoute, "self-service default limits"},
	"PUT /api/v1/admin/settings/scan-approval-policy/":                       {stepUpRoute, "scan governance default"},
	"PUT /api/v1/admin/settings/platform-sensor-proof/":                      {stepUpRoute, "platform sensor domain proof"},
	"POST /api/v1/admin/instance-scan-zones/":                                {stepUpRoute, "an instance scan zone that lets shared sensors reach private ranges"},
	"PUT /api/v1/admin/instance-scan-zones/{zone_id}":                        {stepUpRoute, "the ranges of an instance scan zone"},
	"DELETE /api/v1/admin/instance-scan-zones/{zone_id}":                     {stepUpRoute, "an instance scan zone"},
	"PUT /api/v1/admin/instance-scan-zones/{zone_id}/sensors":                {stepUpRoute, "the shared sensors that serve an instance scan zone"},
	"PUT /api/v1/admin/instance-scan-zones/{zone_id}/organizations":          {stepUpRoute, "the organizations an instance scan zone is assigned to"},
	"PUT /api/v1/admin/settings/shared-sensors/":                             {stepUpRoute, "shared sensors on or off for the instance, and the default for organizations"},
	"POST /api/v1/admin/shared-sensors/{sensor_id}/disable":                  {stepUpRoute, "stops a shared sensor taking jobs"},
	"POST /api/v1/admin/shared-sensors/{sensor_id}/enable":                   {stepUpRoute, "lets a shared sensor take every organization's jobs again"},
	"POST /api/v1/admin/shared-sensors/{sensor_id}/revoke":                   {stepUpRoute, "revokes a shared sensor for good"},
	"POST /api/v1/admin/shared-sensors/{sensor_id}/position":                 {stepUpRoute, "says where a shared sensor stands: its results may count as the view from outside"},
	"POST /api/v1/admin/shared-sensors/jobs/{job_id}/view":                   {routine, "reads a job's targets and logs; changes nothing; reason required, ops_admin+, rate-limited, audited high before data is returned"},
	"PUT /api/v1/admin/settings/shared-sensor-internal-zones/":               {stepUpRoute, "whether shared sensors may scan internal zones"},
	"PUT /api/v1/admin/settings/shared-sensor-anomaly/":                      {stepUpRoute, "shared sensor anomaly alert thresholds"},
	"PUT /api/v1/admin/settings/signup-alerts/":                              {stepUpRoute, "sign-up burst alert thresholds"},
	"PUT /api/v1/admin/settings/shared-sensors/egress":                       {stepUpRoute, "egress addresses every organization is told to allowlist"},
	"POST /api/v1/admin/shared-sensors/enrollment-tokens":                    {stepUpRoute, "shared sensor enrollment token"},
	"POST /api/v1/admin/version-check/import":                                {stepUpRoute, "release feed trust: what the console says about releases"},
	"PUT /api/v1/admin/version-check/enabled":                                {stepUpRoute, "egress and privacy: the daily outbound check"},
	"POST /api/v1/admin/content-packs/":                                      {stepUpRoute, "platform content pack"},
	"POST /api/v1/admin/content-packs/import":                                {stepUpRoute, "platform content pack"},
	"POST /api/v1/admin/content-packs/{id}/revoke":                           {stepUpRoute, "platform content pack"},
	"PUT /api/v1/admin/content-packs/channels/{channel}":                     {stepUpRoute, "platform content pack"},
	"POST /api/v1/admin/content-catalog/import":                              {stepUpRoute, "content catalog bundle import"},
	"POST /api/v1/admin/content-catalog/packages":                            {stepUpRoute, "instance content package"},
	"POST /api/v1/admin/content-catalog/packages/revoke":                     {stepUpRoute, "instance content package"},
	"POST /api/v1/admin/announcements/":                                      {stepUpRoute, "a banner every user sees (phishing channel in a hijacked session)"},
	"POST /api/v1/admin/announcements/{announcement_id}/cancel":              {stepUpRoute, "ends a banner (can hide a maintenance or incident notice)"},
	"POST /api/v1/admin/tenants/{tenantId}/dashboard-data/rebuild":           {routine, "recomputes an organization's derived dashboard facts; ops_admin+, once per hour, audited"},
	"POST /api/v1/admin/threat-intel/sync":                                   {routine, "runs a public feed sync; audited"},
	"PATCH /api/v1/admin/threat-intel/sync/{source}":                         {stepUpRoute, "turning a feed off changes every organization's prioritization"},
	"POST /api/v1/admin/mcp-clients/{id}/block":                              {stepUpRoute, "cuts every organization off an AI client"},
	"POST /api/v1/admin/mcp-clients/{id}/unblock":                            {stepUpRoute, "readmits an AI client that was cut off"},
	"POST /api/v1/admin/target-mappings/":                                    {stepUpRoute, "scanner target mapping: changes which assets every organization's scans take; super_admin, reason, audited"},
	"PATCH /api/v1/admin/target-mappings/{id}":                               {stepUpRoute, "scanner target mapping: changes which assets every organization's scans take; super_admin, reason, audited"},
	"DELETE /api/v1/admin/target-mappings/{id}":                              {stepUpRoute, "scanner target mapping: changes which assets every organization's scans take; super_admin, reason, audited"},

	// Account support actions: they change a person's sign-in state, so
	// step-up as well as reason, rate limit and audit.
	"POST /api/v1/admin/platform-users/{user_id}/revoke-sessions":     {stepUpRoute, "ends a user's sessions; reason, audited"},
	"POST /api/v1/admin/platform-users/{user_id}/block":               {stepUpRoute, "blocks an account everywhere; reason, critical audit"},
	"POST /api/v1/admin/platform-users/{user_id}/unblock":             {stepUpRoute, "lifts an account block; reason, critical audit"},
	"POST /api/v1/admin/platform-users/{user_id}/unlock":              {stepUpRoute, "clears a lockout; reason, audited"},
	"POST /api/v1/admin/platform-users/{user_id}/password-reset":      {stepUpRoute, "emails the user a reset link; reason, audited"},
	"POST /api/v1/admin/platform-users/{user_id}/verification-emails": {stepUpRoute, "re-sends verification; reason, audited"},
	"POST /api/v1/admin/platform-users/{user_id}/reset-link":          {stepUpRoute, "shows a one-hour reset link once, only without email; super_admin, reason, audited"},
	"POST /api/v1/admin/platform-users/{user_id}/mark-verified":       {stepUpRoute, "marks an email verified, only without email; super_admin, reason, audited"},
	"POST /api/v1/admin/platform-users/{user_id}/mfa/reset":           {stepUpRoute, "turns off a user's second factor; super_admin, reason, second approval, audited"},
	"POST /api/v1/admin/platform-users/{user_id}/setup-code":          {stepUpRoute, "shows a one-hour authenticator setup code once; super_admin, reason, audited"},
}

// inventorySessions authenticates every request as one verified super admin.
type inventorySessions struct{ a *admin.AdminUser }

func (s inventorySessions) Authenticate(context.Context, string) (*admin.AdminUser, error) {
	return s.a, nil
}

func (s inventorySessions) AuthenticateSession(context.Context, string) (*admin.AdminUser, *admin.Session, error) {
	now := time.Now()
	return s.a, &admin.Session{ID: shared.NewID(), AdminID: s.a.ID(), MFAVerified: true, AuthMethod: admin.AuthMethodPassword,
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastSeenAt: now}, nil
}

// inventoryRouter registers the admin routes with every handler present (zero
// values: the tests never reach a handler body on a step-up route) and a
// confirmer that records the purposes it is asked about and refuses.
func inventoryRouter(t *testing.T) (infrahttp.Router, *[]string) {
	t.Helper()
	return inventoryRouterWith(t, nil)
}

// inventoryRouterWith is inventoryRouter with a hook to adjust the handlers.
func inventoryRouterWith(t *testing.T, adjust func(*Handlers)) (infrahttp.Router, *[]string) {
	t.Helper()
	router, purposes, _ := inventoryRouterFull(t, adjust)
	return router, purposes
}

// inventoryRouterFresh is inventoryRouter that also reports, per purpose,
// whether the route asked for a fresh check (no step-up window).
func inventoryRouterFresh(t *testing.T) (infrahttp.Router, *[]string, map[string]bool) {
	t.Helper()
	return inventoryRouterFull(t, nil)
}

// inventoryRouterFull is the router with an optional hook to adjust the
// handlers, reporting the purposes asked and whether each asked fresh.
func inventoryRouterFull(t *testing.T, adjust func(*Handlers)) (infrahttp.Router, *[]string, map[string]bool) {
	t.Helper()
	return inventoryRouterRole(t, admin.AdminRoleSuperAdmin, adjust)
}

// inventoryRouterRole is inventoryRouterFull with every request authenticated
// as an administrator of the given role.
func inventoryRouterRole(t *testing.T, role admin.AdminRole, adjust func(*Handlers)) (infrahttp.Router, *[]string, map[string]bool) {
	t.Helper()
	fresh := map[string]bool{}
	now := time.Now()
	a := admin.Reconstitute(shared.NewID(), "root@example.com", "Root", role, true,
		nil, nil, "", 0, nil, nil, "", now, nil, now)
	var h Handlers
	hv := reflect.ValueOf(&h).Elem()
	for i := 0; i < hv.NumField(); i++ {
		f := hv.Field(i)
		if f.Kind() == reflect.Ptr && f.Type().Elem().Kind() == reflect.Struct &&
			strings.HasSuffix(f.Type().Elem().PkgPath(), "/http/handler") {
			f.Set(reflect.New(f.Type().Elem()))
		}
	}
	h.AdminAuthMiddleware = middleware.NewAdminAuthMiddleware(inventorySessions{a}, logger.NewNop())
	purposes := &[]string{}
	h.AdminStepUp = middleware.AdminStepUpFunc(func(ctx context.Context, _ *admin.AdminUser, _ *admin.Session, code, purpose string, _ middleware.AdminStepUpClient) error {
		*purposes = append(*purposes, purpose)
		fresh[purpose] = admin.FreshStepUpRequired(ctx)
		if code != "" {
			t.Errorf("no step-up header was sent, got code %q", code)
		}
		return admin.ErrStepUpRequired
	})
	if adjust != nil {
		adjust(&h)
	}
	router := infrahttp.NewChiRouter()
	registerAdminRoutes(router, h, nil)
	return router, purposes, fresh
}

// Adding a key, replacing recovery codes, turning the factor policy and
// recovering an organization owner must not ride the step-up window.
func TestFactorRoutesDemandFreshStepUp(t *testing.T) {
	router, _, fresh := inventoryRouterFresh(t)
	handler := router.Handler()
	for _, c := range []struct{ method, path, purpose string }{
		{"POST", "/api/v1/admin/auth/webauthn/credentials/options", "webauthn.register"},
		{"POST", "/api/v1/admin/auth/recovery-codes", "recovery_codes.generate"},
		{"POST", "/api/v1/admin/auth/elevate", "console.elevate"},
		{"PUT", "/api/v1/admin/settings/console-mfa/", "settings.console_mfa"},
		// Settings whose loosening is a security decision (RFC-079).
		{"PUT", "/api/v1/admin/settings/captcha/", "settings.captcha"},
		{"PUT", "/api/v1/admin/settings/region/", "settings.region"},
		{"PUT", "/api/v1/admin/settings/auth-mfa/", "settings.auth_mfa"},
		{"PUT", "/api/v1/admin/settings/organization-setup/", "settings.organization_setup"},
		{"PUT", "/api/v1/admin/settings/scope-blocked-names/", "settings.scope_blocked_names"},
		{"POST", "/api/v1/admin/settings/scope-blocked-names/exceptions", "settings.scope_name_exception"},
		{"PUT", "/api/v1/admin/settings/email-relay/", "settings.email_relay"},
		{"PUT", "/api/v1/admin/settings/leaked-secret-storage/", "settings.leaked_secret_storage"},
		{"POST", "/api/v1/admin/settings/leaked-secret-storage/encrypt", "leaked_accounts.encrypt_fields"},
		{"PUT", "/api/v1/admin/settings/private-destinations/", "settings.private_destinations"},
		{"PUT", "/api/v1/admin/settings/tenable-connector/", "settings.tenable_connector"},
		{"PUT", "/api/v1/admin/settings/second-approval/", "settings.second_approval"},
		{"PUT", "/api/v1/admin/settings/outbound-connections/", "settings.outbound_connections"},
		{"PUT", "/api/v1/admin/settings/vulnfeed-sources/", "settings.vulnfeed_sources"},
		{"PUT", "/api/v1/admin/settings/feed-freshness/", "settings.feed_freshness"},
		{"PUT", "/api/v1/admin/settings/alerts/", "settings.alerts"},
		{"PUT", "/api/v1/admin/settings/ai/", "settings.ai"},
		{"PUT", "/api/v1/admin/settings/ai/internal", "settings.ai_internal"},
		{"DELETE", "/api/v1/admin/settings/ai/internal", "settings.ai_internal"},
		{"PUT", "/api/v1/admin/settings/ai/org-policy", "settings.ai_org_policy"},
		// Who receives password-reset mail, who may create an organization,
		// and who may sign in to the console.
		{"PUT", "/api/v1/admin/settings/email/", "settings.email"},
		{"PUT", "/api/v1/admin/settings/signup/", "settings.signup"},
		{"PUT", "/api/v1/admin/platform-idp/", "platform_idp.update"},
		{"DELETE", "/api/v1/admin/platform-idp/", "platform_idp.delete"},
		{"POST", "/api/v1/admin/approvals/" + shared.NewID().String() + "/approve", "approval.approve"},
		{"POST", "/api/v1/admin/tenants/" + shared.NewID().String() + "/users", "organization.owner_create"},
		{"POST", "/api/v1/admin/tenants/" + shared.NewID().String() + "/suspend", "organization.suspend"},
		{"POST", "/api/v1/admin/tenants/" + shared.NewID().String() + "/unsuspend", "organization.unsuspend"},
		{"POST", "/api/v1/admin/tenants/" + shared.NewID().String() + "/sso/lock", "organization.sso_lock"},
		{"POST", "/api/v1/admin/tenants/" + shared.NewID().String() + "/sso/unlock", "organization.sso_unlock"},
		{"POST", "/api/v1/admin/tenants/" + shared.NewID().String() + "/sso/connections/" + shared.NewID().String() + "/turn-off", "organization.sso_turn_off"},
		{"POST", "/api/v1/admin/tenants/" + shared.NewID().String() + "/purge", "organization.purge"},
		// Account credentials: a reset link handed to the administrator, an
		// email marked verified without the person, a second factor removed.
		{"POST", "/api/v1/admin/platform-users/" + shared.NewID().String() + "/reset-link", "platform_user.reset_link"},
		{"POST", "/api/v1/admin/platform-users/" + shared.NewID().String() + "/mark-verified", "platform_user.mark_verified"},
		{"POST", "/api/v1/admin/platform-users/" + shared.NewID().String() + "/mfa/reset", "platform_user.mfa_reset"},
		// Who is an administrator, what they may do, and how they sign in: a
		// code each time, never the window another action opened.
		{"DELETE", "/api/v1/admin/auth/webauthn/credentials/" + shared.NewID().String(), "webauthn.remove"},
		{"POST", "/api/v1/admin/administrators/", "admin.provision"},
		{"POST", "/api/v1/admin/administrators/promotions", "admin.promote"},
		{"PATCH", "/api/v1/admin/users/" + shared.NewID().String(), "admin.update"},
		{"DELETE", "/api/v1/admin/users/" + shared.NewID().String(), "admin.delete"},
		{"POST", "/api/v1/admin/users/" + shared.NewID().String() + "/reset-credentials", "admin.reset_credentials"},
		{"POST", "/api/v1/admin/users/" + shared.NewID().String() + "/break-glass-test", "admin.break_glass_test"},
		{"DELETE", "/api/v1/admin/users/" + shared.NewID().String() + "/idp-binding", "admin.idp_unbind"},
		{"POST", "/api/v1/admin/users/" + shared.NewID().String() + "/platform-roles", "platform_role.assign"},
		{"DELETE", "/api/v1/admin/users/" + shared.NewID().String() + "/platform-roles/security_admin", "platform_role.revoke"},
		{"POST", "/api/v1/admin/platform-users/" + shared.NewID().String() + "/setup-code", "platform_user.setup_code"},
	} {
		req := httptest.NewRequest(c.method, c.path, strings.NewReader(`{}`))
		req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: "s"})
		req.AddCookie(&http.Cookie{Name: middleware.AdminCSRFCookie, Value: "c"})
		req.Header.Set(middleware.CSRFHeaderName, middleware.AdminCSRFToken("s"))
		func() {
			// A route that does not ask reaches a zero-value handler, which
			// may panic.
			defer func() { _ = recover() }()
			handler.ServeHTTP(httptest.NewRecorder(), req)
		}()
		got, asked := fresh[c.purpose]
		if !asked || !got {
			t.Errorf("%s %s (%s): fresh check asked=%v fresh=%v", c.method, c.path, c.purpose, asked, got)
		}
	}
}

// riddenOnWindow are the only writes on administrators and their sign-in that
// the step-up window covers: both only take access away or withdraw a request.
var riddenOnWindow = map[string]bool{
	"console.session_end":    true,
	"admin.promotion_cancel": true,
	// Changes a label on the caller's own key, nothing about sign-in.
	"webauthn.rename": true,
}

// A write on administrators, their roles, their sign-in factors or their
// sessions asks for a code each time. A new route there fails this test until it
// asks each time, or is listed above with the reason.
func TestAdministratorSignInRoutesNeverRideTheWindow(t *testing.T) {
	prefixes := []string{
		"/api/v1/admin/administrators",
		"/api/v1/admin/users",
		"/api/v1/admin/auth/webauthn/credentials",
		"/api/v1/admin/auth/recovery-codes",
		"/api/v1/admin/console-sessions",
		"/api/v1/admin/platform-idp",
	}
	router, purposes, fresh := inventoryRouterFresh(t)
	handler := router.Handler()
	n := 0
	for _, key := range adminWrites(t, router) {
		entry := adminWriteInventory[key]
		method, path, _ := strings.Cut(key, " ")
		if entry.class != stepUpRoute || !slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(path, p) }) {
			continue
		}
		path = strings.NewReplacer("{id}", shared.NewID().String(), "{role}", "security_admin",
			"{console_session_id}", shared.NewID().String()).Replace(path)
		before := len(*purposes)
		req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(`{}`))
		req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: "s"})
		req.AddCookie(&http.Cookie{Name: middleware.AdminCSRFCookie, Value: "c"})
		req.Header.Set(middleware.CSRFHeaderName, middleware.AdminCSRFToken("s"))
		func() {
			// A route that does not ask reaches a zero-value handler, which
			// may panic.
			defer func() { _ = recover() }()
			handler.ServeHTTP(httptest.NewRecorder(), req)
		}()
		if len(*purposes) == before {
			t.Errorf("%s: no step-up asked", key)
			continue
		}
		n++
		purpose := (*purposes)[len(*purposes)-1]
		if !fresh[purpose] && !riddenOnWindow[purpose] {
			t.Errorf("%s (%s) rides the step-up window: use freshStepUp", key, purpose)
		}
	}
	if n < 15 {
		t.Fatalf("only %d administrator sign-in writes found", n)
	}
}

func adminWrites(t *testing.T, router infrahttp.Router) []string {
	t.Helper()
	var out []string
	_ = router.Walk(func(method, path string, _ http.Handler) error {
		if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
			return nil
		}
		if strings.HasPrefix(path, "/api/v1/admin") {
			out = append(out, method+" "+path)
		}
		return nil
	})
	sort.Strings(out)
	return out
}

// Every console write is classified, and every listed route exists.
func TestAdminWriteRoutesClassified(t *testing.T) {
	router, _ := inventoryRouter(t)
	writes := adminWrites(t, router)
	if len(writes) < 40 {
		t.Fatalf("only %d admin writes registered: the inventory router lost routes", len(writes))
	}
	seen := map[string]bool{}
	for _, key := range writes {
		seen[key] = true
		if _, ok := adminWriteInventory[key]; !ok {
			t.Errorf("unclassified console write %q: add it to adminWriteInventory (identity, privilege or platform-trust changes take stepUp)", key)
		}
	}
	for key := range adminWriteInventory {
		if !seen[key] {
			t.Errorf("adminWriteInventory lists %q but no such route is registered", key)
		}
	}
}

// A step-up route refuses without a code before its handler runs; every other
// write never asks the route-level step-up (no double confirmation).
func TestAdminStepUpRoutesRefuseWithoutCode(t *testing.T) {
	router, purposes := inventoryRouter(t)
	handler := router.Handler()
	for _, key := range adminWrites(t, router) {
		entry, ok := adminWriteInventory[key]
		if !ok || entry.class == signIn {
			continue
		}
		method, path, _ := strings.Cut(key, " ")
		path = strings.NewReplacer(
			"{id}", shared.NewID().String(), "{tenantId}", shared.NewID().String(),
			"{user_id}", shared.NewID().String(), "{console_session_id}", shared.NewID().String(),
			"{announcement_id}", shared.NewID().String(), "{module_id}", "pentest",
			"{id}", shared.NewID().String(),
			"{key}", "seats", "{channel}", "stable", "{source}", "epss",
			"{namespace}", "acme", "{name}", "words", "{version}", "1.0.0",
		).Replace(path)
		before := len(*purposes)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(`{}`))
		req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: "s"})
		req.AddCookie(&http.Cookie{Name: middleware.AdminCSRFCookie, Value: "c"})
		req.Header.Set(middleware.CSRFHeaderName, middleware.AdminCSRFToken("s"))
		func() {
			// A zero-value handler body may panic on a non-step-up route;
			// reaching it is the point, the panic is not.
			defer func() { _ = recover() }()
			handler.ServeHTTP(rec, req)
		}()
		asked := len(*purposes) > before
		switch entry.class {
		case stepUpRoute:
			if !asked {
				t.Errorf("%s: route-level step-up not applied", key)
				continue
			}
			if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), string(middleware.CodeAdminStepUpRequired)) {
				t.Errorf("%s: want 401 %s, got %d %s", key, middleware.CodeAdminStepUpRequired, rec.Code, rec.Body.String())
			}
		default:
			if asked {
				t.Errorf("%s (%s) asked the route-level step-up: reclassify it as step-up", key, entry.class)
			}
		}
	}
}

// Every console route, reads included, refuses a client outside the console
// networks at the route itself (RequireAdminNetwork), so a path the
// server-wide gate read differently still cannot reach a console handler.
func TestAdminRoutesRefuseOutsideNetworks(t *testing.T) {
	router, _ := inventoryRouterWith(t, func(h *Handlers) {
		h.AdminNetwork = middleware.RequireAdminNetwork([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, nil)
	})
	handler := router.Handler()
	n := 0
	_ = router.Walk(func(method, path string, _ http.Handler) error {
		if !strings.HasPrefix(path, "/api/v1/admin") {
			return nil
		}
		n++
		p := strings.NewReplacer("{id}", shared.NewID().String(), "{tenantId}", shared.NewID().String(),
			"{user_id}", shared.NewID().String(), "{console_session_id}", shared.NewID().String(),
			"{announcement_id}", shared.NewID().String(), "{module_id}", "pentest", "{key}", "seats",
			"{channel}", "stable", "{source}", "epss").Replace(path)
		for _, raw := range []string{p, strings.Replace(p, "/api/v1/admin", "/api/v1//admin", 1)} {
			req := httptest.NewRequest(method, raw, strings.NewReader(`{}`))
			req.RemoteAddr = "203.0.113.9:5000"
			req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: "s"})
			req.AddCookie(&http.Cookie{Name: middleware.AdminCSRFCookie, Value: "c"})
			req.Header.Set(middleware.CSRFHeaderName, middleware.AdminCSRFToken("s"))
			rec := httptest.NewRecorder()
			func() {
				defer func() { _ = recover() }()
				handler.ServeHTTP(rec, req)
			}()
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), string(middleware.CodeAdminNetworkNotAllowed)) {
				t.Errorf("%s %s from outside: %d %s", method, raw, rec.Code, rec.Body.String())
			}
		}
		return nil
	})
	if n < 60 {
		t.Fatalf("only %d console routes walked", n)
	}
}

// Target mapping writes change which assets every organization's scans take:
// operations and read-only administrators are refused before the step-up, and
// a super admin must confirm with a step-up (purpose target_mapping.change).
func TestTargetMappingWritesAreSuperAdminWithStepUp(t *testing.T) {
	id := shared.NewID().String()
	writes := [][2]string{
		{http.MethodPost, "/api/v1/admin/target-mappings/"},
		{http.MethodPatch, "/api/v1/admin/target-mappings/" + id},
		{http.MethodDelete, "/api/v1/admin/target-mappings/" + id},
	}
	do := func(role admin.AdminRole, method, path string) (*httptest.ResponseRecorder, *[]string) {
		router, purposes, _ := inventoryRouterRole(t, role, nil)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(`{}`))
		req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: "s"})
		req.AddCookie(&http.Cookie{Name: middleware.AdminCSRFCookie, Value: "c"})
		req.Header.Set(middleware.CSRFHeaderName, middleware.AdminCSRFToken("s"))
		func() {
			defer func() { _ = recover() }()
			router.Handler().ServeHTTP(rec, req)
		}()
		return rec, purposes
	}
	for _, w := range writes {
		for _, role := range []admin.AdminRole{admin.AdminRoleReadonly, admin.AdminRoleOpsAdmin} {
			rec, purposes := do(role, w[0], w[1])
			if rec.Code != http.StatusForbidden || len(*purposes) != 0 {
				t.Errorf("%s %s as %s: %d (step-up asked %v), want 403 before any step-up", w[0], w[1], role, rec.Code, *purposes)
			}
		}
		rec, purposes := do(admin.AdminRoleSuperAdmin, w[0], w[1])
		if rec.Code != http.StatusUnauthorized || len(*purposes) != 1 || (*purposes)[0] != "target_mapping.change" {
			t.Errorf("%s %s as super admin without a code: %d purposes %v, want 401 asking target_mapping.change", w[0], w[1], rec.Code, *purposes)
		}
	}
}
