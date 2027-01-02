package routes

import (
	"net/http"

	"github.com/openctemio/openctem/server/pkg/apierror"
)

// registerAdminPlatformSettingsRoutes mounts the settings that moved from
// the environment into the console (RFC-079):
//
//	/admin/settings/captcha        any admin   PUT: super_admin + fresh step-up + reason
//	                                           (critical audit, admins told);
//	                                           verify: super_admin
//	/admin/settings/region         any admin   PUT (once, before the first
//	                                           organization): super_admin + fresh
//	                                           step-up + reason (critical audit)
//	/admin/settings/storage-quota  any admin   PUT: super_admin + step-up (audited)
//	/admin/settings/feed-relay     any admin   PUT: super_admin + step-up (audited)
//	/admin/settings/feed-freshness any admin   PUT: super_admin + fresh step-up + reason
//	                                           (critical audit, admins told)
//	/admin/settings/alerts         any admin   PUT: super_admin + fresh step-up + reason
//	                                           (critical audit, admins told);
//	                                           test: super_admin
//	/admin/alert-destinations      any admin   test and seen: super_admin
//	/admin/settings/auth-mfa       any admin   PUT: super_admin + fresh step-up + reason
//	                                           (critical audit, admins told)
//	/admin/settings/organization-setup  any admin  PUT: platform owner + fresh step-up + reason
//	                                           (critical audit, admins told, every
//	                                           organization's log); keep: platform
//	                                           owner, no step-up (nothing opens)
//	/admin/settings/email-relay    any admin   PUT: super_admin + fresh step-up + reason
//	                                           (critical audit, admins told)
//	/admin/settings/leaked-secret-storage  any admin   PUT: super_admin + fresh step-up
//	                                           + reason (critical audit, admins told)
//	/admin/settings/ai             any admin   PUT: super_admin + fresh step-up + reason
//	                                           (critical audit, admins told);
//	                                           test: super_admin + step-up window
//	/admin/settings/social-login-providers   any admin   PUT /{provider}: super_admin + fresh step-up
//	                                           + reason (critical audit, admins told);
//	                                           test: super_admin
//	/admin/settings/scope-blocked-names     any admin   PUT, exceptions POST: platform
//	                                           owner + fresh step-up + reason (critical
//	                                           audit, admins told; a second owner on a
//	                                           hosted service for grants, extensions
//	                                           and turning the government rule off)
//	/admin/settings/private-destinations   any admin   PUT: platform owner
//	                                           (platform.settings.network) + fresh step-up
//	                                           + reason (critical audit, admins told);
//	                                           test: the same permission, rate limited,
//	                                           resolves only
//	/admin/settings/tenable-connector      platform.sensors.read   PUT: platform
//	                                           owner (platform.settings.network) + fresh
//	                                           step-up (critical audit, admins told,
//	                                           the organizations' own logs)
//	/admin/settings/second-approval        any admin   PUT: platform owner
//	                                           (platform.settings.network) + fresh step-up
//	                                           + reason (critical audit, admins told);
//	                                           turning it on needs another owner who can
//	                                           approve, turning it off a second approval
//	/admin/settings/vulnfeed-sources       any admin   PUT: platform owner
//	                                           (platform.settings.feed_sources) + fresh
//	                                           step-up + reason (critical audit, admins
//	                                           told); test: the same permission, rate
//	                                           limited, verifies only (never imports)
//
// Secrets are never returned by any of them.
func registerAdminPlatformSettingsRoutes(router Router, h Handlers, adminMiddlewares []Middleware,
	stepUp, freshStepUp func(purpose string) Middleware) {
	ps := h.AdminPlatformSettings
	if ps == nil {
		return
	}
	// A setting whose service is not wired answers 503 (the routes always
	// exist, so the route inventories see them).
	on := func(wired bool, f http.HandlerFunc) http.HandlerFunc {
		if wired {
			return f
		}
		return func(w http.ResponseWriter, _ *http.Request) {
			apierror.ServiceUnavailable("This setting is not available").WriteJSON(w)
		}
	}
	captcha, region, quota, alerts, ai := ps.Captcha != nil, ps.Region != nil, ps.StorageQuota != nil, ps.Alerts != nil, ps.AI != nil
	dests := ps.AlertDestinations != nil
	// Each test sends real messages: bounded per administrator, together with
	// the test e-mail.
	var testLimit []Middleware
	if h.AdminEmailTestLimiter != nil {
		testLimit = append(testLimit, h.AdminEmailTestLimiter.WriteMiddleware())
	}
	social := ps.SocialLogin != nil
	// The client check asks a provider with a secret: bounded like a sign-in
	// attempt, in its own bucket.
	checkRL := newAuthRateLimiter("console-settings-check").LoginMiddleware()
	router.Group("/api/v1/admin/settings/captcha", func(r Router) {
		r.GET("/", on(captcha, ps.GetCaptcha))
		r.PUT("/", on(captcha, ps.UpdateCaptcha), freshStepUp("settings.captcha"))
		r.POST("/verify", on(captcha, ps.VerifyCaptcha))
	}, adminMiddlewares...)
	router.Group("/api/v1/admin/settings/region", func(r Router) {
		r.GET("/", on(region, ps.GetRegion))
		r.PUT("/", on(region, ps.SetRegion), freshStepUp("settings.region"))
	}, adminMiddlewares...)
	router.Group("/api/v1/admin/settings/storage-quota", func(r Router) {
		r.GET("/", on(quota, ps.GetStorageQuota))
		r.PUT("/", on(quota, ps.UpdateStorageQuota), stepUp("settings.storage_quota"))
	}, adminMiddlewares...)
	// Feed delivery (RFC-142): direct, or through a platform relay sensor.
	relay := h.FeedRelay != nil
	router.Group("/api/v1/admin/settings/feed-relay", func(r Router) {
		r.GET("/", on(relay, func(w http.ResponseWriter, r *http.Request) { h.FeedRelay.Status(w, r) }))
		r.PUT("/", on(relay, func(w http.ResponseWriter, r *http.Request) { h.FeedRelay.Update(w, r) }), stepUp("settings.feed_relay"))
	}, adminMiddlewares...)
	// How old the vulnerability data may be (feed stale limits).
	feedLimits := ps.FeedLimits != nil
	router.Group("/api/v1/admin/settings/feed-freshness", func(r Router) {
		r.GET("/", on(feedLimits, ps.GetFeedFreshnessLimits))
		r.PUT("/", on(feedLimits, ps.UpdateFeedFreshnessLimits), freshStepUp("settings.feed_freshness"))
	}, adminMiddlewares...)
	scanIdent := ps.ScanIdentity != nil
	router.Group("/api/v1/admin/settings/scan-identification", func(r Router) {
		r.GET("/", on(scanIdent, ps.GetScanIdentification))
		r.PUT("/", on(scanIdent, ps.UpdateScanIdentification), stepUp("settings.scan_identification"))
	}, adminMiddlewares...)
	mfaFloor := ps.MFA != nil
	router.Group("/api/v1/admin/settings/auth-mfa", func(r Router) {
		r.GET("/", on(mfaFloor, ps.GetMFAFloor))
		r.PUT("/", on(mfaFloor, ps.UpdateMFAFloor), freshStepUp("settings.auth_mfa"))
	}, adminMiddlewares...)
	// Keeping the setting opens nothing, so only a change asks for a code.
	orgSetup := ps.OrganizationSetup != nil
	router.Group("/api/v1/admin/settings/organization-setup", func(r Router) {
		r.GET("/", on(orgSetup, ps.GetOrganizationSetup))
		r.PUT("/", on(orgSetup, ps.UpdateOrganizationSetup), freshStepUp("settings.organization_setup"))
		r.POST("/keep", on(orgSetup, ps.KeepOrganizationSetup))
	}, adminMiddlewares...)
	emailRelay := ps.EmailRelay != nil
	router.Group("/api/v1/admin/settings/email-relay", func(r Router) {
		r.GET("/", on(emailRelay, ps.GetEmailRelay))
		r.PUT("/", on(emailRelay, ps.UpdateEmailRelay), freshStepUp("settings.email_relay"))
	}, adminMiddlewares...)
	leakedSecrets := ps.LeakedSecretStorage != nil
	router.Group("/api/v1/admin/settings/leaked-secret-storage", func(r Router) {
		r.GET("/", on(leakedSecrets, ps.GetLeakedSecretStorage))
		r.PUT("/", on(leakedSecrets, ps.UpdateLeakedSecretStorage), freshStepUp("settings.leaked_secret_storage"))
		r.GET("/clear-fields", on(leakedSecrets, ps.GetLeakedClearFields))
		r.POST("/encrypt", on(leakedSecrets, ps.EncryptLeakedClearFields), freshStepUp("leaked_accounts.encrypt_fields"))
	}, adminMiddlewares...)
	router.Group("/api/v1/admin/settings/alerts", func(r Router) {
		r.GET("/", on(alerts, ps.GetAlertWebhook))
		r.PUT("/", on(alerts, ps.UpdateAlertWebhook), freshStepUp("settings.alerts"))
		r.POST("/test", on(dests, ps.TestAlertWebhook), testLimit...)
	}, adminMiddlewares...)
	router.Group("/api/v1/admin/alert-destinations", func(r Router) {
		r.GET("/", on(dests, ps.ListAlertDestinations))
		r.POST("/{id}/test", on(dests, ps.TestAlertDestination), testLimit...)
		r.POST("/{id}/seen", on(dests, ps.AnswerAlertDestination))
	}, adminMiddlewares...)
	router.Group("/api/v1/admin/settings/ai", func(r Router) {
		r.GET("/", on(ai, ps.GetPlatformAI))
		r.PUT("/", on(ai, ps.UpdatePlatformAI), freshStepUp("settings.ai"))
		r.POST("/test", on(ai, ps.TestPlatformAI), stepUp("settings.ai_test"))
		r.PUT("/internal", on(ai, ps.MarkPlatformAIInternal), freshStepUp("settings.ai_internal"))
		r.DELETE("/internal", on(ai, ps.UnmarkPlatformAIInternal), freshStepUp("settings.ai_internal"))
		r.PUT("/org-policy", on(ai, ps.UpdateOrgAIPolicy), freshStepUp("settings.ai_org_policy"))
	}, adminMiddlewares...)
	// Blocked target names (RFC-154).
	scopeNames := ps.ScopeNames != nil
	router.Group("/api/v1/admin/settings/scope-blocked-names", func(r Router) {
		r.GET("/", on(scopeNames, ps.GetScopeBlockedNames))
		r.PUT("/", on(scopeNames, ps.UpdateScopeBlockedNames), freshStepUp("settings.scope_blocked_names"))
		r.GET("/exceptions", on(scopeNames, ps.ListScopeNameExceptions))
		r.POST("/exceptions", on(scopeNames, ps.GrantScopeNameException), freshStepUp("settings.scope_name_exception"))
		r.POST("/exceptions/{id}/extend", on(scopeNames, ps.ExtendScopeNameException), freshStepUp("settings.scope_name_exception"))
		r.POST("/exceptions/{id}/revoke", on(scopeNames, ps.RevokeScopeNameException), freshStepUp("settings.scope_name_exception"))
	}, adminMiddlewares...)
	// Private network destinations: opens the platform's own network to every
	// organization. The test only resolves (never connects), bounded per
	// administrator.
	privateDest := ps.PrivateDestinations != nil
	router.Group("/api/v1/admin/settings/private-destinations", func(r Router) {
		r.GET("/", on(privateDest, ps.GetPrivateDestinations))
		r.PUT("/", on(privateDest, ps.UpdatePrivateDestinations), freshStepUp("settings.private_destinations"))
		testMW := []Middleware{}
		if h.AdminDestinationTestLimiter != nil {
			testMW = append(testMW, h.AdminDestinationTestLimiter.WriteMiddleware())
		}
		r.POST("/test", on(privateDest, ps.TestPrivateDestination), testMW...)
	}, adminMiddlewares...)
	// Which organization the platform's own Tenable.sc connector serves:
	// its keys go to that connector, so only a platform owner names one.
	tenableConnector := ps.TenableConnector != nil
	router.Group("/api/v1/admin/settings/tenable-connector", func(r Router) {
		r.GET("/", on(tenableConnector, ps.GetTenableConnector))
		r.PUT("/", on(tenableConnector, ps.UpdateTenableConnector), freshStepUp("settings.tenable_connector"))
	}, adminMiddlewares...)
	// Second approval of private networks and platform roles: off until a
	// platform owner turns it on; turning it off is itself protected.
	secondApproval := ps.SecondApproval != nil
	router.Group("/api/v1/admin/settings/second-approval", func(r Router) {
		r.GET("/", on(secondApproval, ps.GetSecondApproval))
		r.PUT("/", on(secondApproval, ps.UpdateSecondApproval), freshStepUp("settings.second_approval"))
	}, adminMiddlewares...)
	// Outbound connections: routes every organization's integration traffic.
	// The test sends one request through the chosen route, bounded per
	// administrator like the destination test.
	outbound := ps.OutboundProxy != nil
	router.Group("/api/v1/admin/settings/outbound-connections", func(r Router) {
		r.GET("/", on(outbound, ps.GetOutboundConnections))
		r.PUT("/", on(outbound, ps.UpdateOutboundConnections), freshStepUp("settings.outbound_connections"))
		testMW := []Middleware{}
		if h.AdminDestinationTestLimiter != nil {
			testMW = append(testMW, h.AdminDestinationTestLimiter.WriteMiddleware())
		}
		r.POST("/test", on(outbound, ps.TestOutboundConnection), testMW...)
	}, adminMiddlewares...)
	// Vulnerability feed address: the test makes outbound requests to the
	// addresses given (through the guarded feed client), bounded per
	// administrator like the destination test.
	feedSources := ps.VulnFeedSources != nil
	router.Group("/api/v1/admin/settings/vulnfeed-sources", func(r Router) {
		r.GET("/", on(feedSources, ps.GetVulnFeedSources))
		r.PUT("/", on(feedSources, ps.UpdateVulnFeedSources), freshStepUp("settings.vulnfeed_sources"))
		testMW := []Middleware{}
		if h.AdminDestinationTestLimiter != nil {
			testMW = append(testMW, h.AdminDestinationTestLimiter.WriteMiddleware())
		}
		r.POST("/test", on(feedSources, ps.TestVulnFeedSources), testMW...)
	}, adminMiddlewares...)
	router.Group("/api/v1/admin/settings/social-login-providers", func(r Router) {
		r.GET("/", on(social, ps.GetSocialLogin))
		r.PUT("/{provider}", on(social, ps.UpdateSocialLogin), freshStepUp("settings.social_login"))
		r.POST("/{provider}/test", on(social, ps.CheckSocialLogin), checkRL)
	}, adminMiddlewares...)
}
