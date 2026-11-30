// Package weblink holds the web console links the server emits (in
// notifications, audit-derived notices and the security overview), so a page
// that moves is changed in one place. Every link must be a current route,
// never a source of the web's legacy redirects (web/src/config/legacy-routes.ts):
// TestServerLinksAreCurrentRoutes enforces it.
package weblink

// Settings › Sign-in: how people sign in (Sign-in tab) and who may join
// (Joining tab). The anchors are the page's section ids.
const (
	SignIn                = "/settings/sign-in"
	SignInTwoFactor       = SignIn + "#two-factor"
	SignInEmailVerify     = SignIn + "#email-verification"
	SignInIPAllowlist     = SignIn + "#ip-allowlist"
	SignInSingleSignOn    = SignIn + "#single-sign-on"
	SignInVerifiedDomains = SignIn + "?tab=domains"
	SignInSSOApprovals    = SignIn + "?tab=sso-approvals"
	FindingApprovals      = "/settings/approvals"
)
