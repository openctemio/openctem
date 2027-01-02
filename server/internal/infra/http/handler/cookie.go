package handler

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
)

// TenantCookieData represents the tenant info stored in cookie.
// This is read by frontend to know which tenant user is currently in.
type TenantCookieData struct {
	ID   string      `json:"id"`
	Slug string      `json:"slug"`
	Role rolekey.Key `json:"role" swaggertype:"string"`
}

const (
	// DefaultTenantCookieName is the default name of the cookie storing the current tenant ID.
	// This is NOT httpOnly because frontend needs to read it.
	DefaultTenantCookieName = "app_tenant"
)

// CookieConfig holds cookie configuration for authentication.
type CookieConfig struct {
	Secure                 bool
	Domain                 string
	SameSite               http.SameSite
	Path                   string
	AccessTokenCookieName  string // Configurable access token cookie name
	RefreshTokenCookieName string // Configurable refresh token cookie name
	TenantCookieName       string // Configurable tenant cookie name
}

// NewCookieConfig creates a CookieConfig from AuthConfig.
func NewCookieConfig(cfg config.AuthConfig) CookieConfig {
	sameSite := http.SameSiteLaxMode
	switch strings.ToLower(cfg.CookieSameSite) {
	case "strict":
		sameSite = http.SameSiteStrictMode
	case "none":
		sameSite = http.SameSiteNoneMode
	case "lax":
		sameSite = http.SameSiteLaxMode
	}

	// Use configured cookie name, default to "auth_token" for access token
	accessTokenCookieName := cfg.AccessTokenCookieName
	if accessTokenCookieName == "" {
		accessTokenCookieName = "auth_token"
	}

	// Use configured cookie name, default to "refresh_token" for backward compatibility
	refreshTokenCookieName := cfg.RefreshTokenCookieName
	if refreshTokenCookieName == "" {
		refreshTokenCookieName = "refresh_token"
	}

	// Use configured tenant cookie name, default to "app_tenant"
	tenantCookieName := cfg.TenantCookieName
	if tenantCookieName == "" {
		tenantCookieName = DefaultTenantCookieName
	}

	return CookieConfig{
		Secure:                 cfg.CookieSecure,
		Domain:                 cfg.CookieDomain,
		SameSite:               sameSite,
		Path:                   "/", // Set to root so frontend can clear cookies
		AccessTokenCookieName:  accessTokenCookieName,
		RefreshTokenCookieName: refreshTokenCookieName,
		TenantCookieName:       tenantCookieName,
	}
}

// SetRefreshTokenCookie sets the refresh token in an httpOnly cookie.
// This is more secure than storing in localStorage as it prevents XSS attacks.
func SetRefreshTokenCookie(w http.ResponseWriter, token string, expiresAt time.Time, cfg CookieConfig) {
	cookie := &http.Cookie{
		Name:     cfg.RefreshTokenCookieName,
		Value:    token,
		Path:     cfg.Path,
		Domain:   cfg.Domain,
		Expires:  expiresAt,
		MaxAge:   int(time.Until(expiresAt).Seconds()),
		Secure:   cfg.Secure,
		HttpOnly: true, // Prevents JavaScript access - XSS protection
		SameSite: cfg.SameSite,
	}
	http.SetCookie(w, cookie)
}

// ClearRefreshTokenCookie removes the refresh token cookie.
func ClearRefreshTokenCookie(w http.ResponseWriter, cfg CookieConfig) {
	cookie := &http.Cookie{
		Name:     cfg.RefreshTokenCookieName,
		Value:    "",
		Path:     cfg.Path,
		Domain:   cfg.Domain,
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		Secure:   cfg.Secure,
		HttpOnly: true,
		SameSite: cfg.SameSite,
	}
	http.SetCookie(w, cookie)
}

// GetRefreshTokenFromCookie extracts the refresh token from the httpOnly cookie.
// Falls back to request body if cookie is not present (for backward compatibility).
func GetRefreshTokenFromCookie(r *http.Request, cfg CookieConfig) string {
	cookie, err := r.Cookie(cfg.RefreshTokenCookieName)
	if err != nil {
		return ""
	}
	return cookie.Value
}

// The setup token cookies: proof that this browser was already shown the
// authenticator secret that waits for its first code, so a page load shows the
// same one again (docs/specs/authenticator-setup-keeps-its-code.md).
const (
	mfaSetupCookie      = "mfa_setup"
	adminMFASetupCookie = "admin_mfa_setup"
)

// The known-browser cookies of the two sites (they may share a host). The
// value signs nobody in; it says which count a password try goes into.
const (
	signInDeviceCookie      = "sign_in_device"
	adminSignInDeviceCookie = "admin_sign_in_device"
)

// setSignInDeviceCookie keeps the known-browser value of a completed sign-in.
// An empty value leaves the cookie as it is.
func setSignInDeviceCookie(w http.ResponseWriter, name, value string, secure bool) {
	if value == "" {
		return
	}
	setSetupTokenCookie(w, name, value, auth.KnownBrowserAge, secure)
}

// setupTokenCookieName is name, with the __Host- prefix when cookies are
// Secure: no other host, a subdomain included, can then plant the token of a
// secret it knows.
func setupTokenCookieName(name string, secure bool) string {
	if secure {
		return "__Host-" + name
	}
	return name
}

// setSetupTokenCookie keeps token in this browser; an empty token removes it.
func setSetupTokenCookie(w http.ResponseWriter, name, token string, ttl time.Duration, secure bool) {
	maxAge := int(ttl.Seconds())
	if token == "" {
		maxAge = -1
	}
	//nolint:gosec // G124: HttpOnly and SameSite=Strict are fixed; Secure follows the deployment's cookie setting, like every cookie here.
	http.SetCookie(w, &http.Cookie{
		Name: setupTokenCookieName(name, secure), Value: token, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode,
	})
}

// setupTokenFromCookie reads the setup token, or "" when there is none.
func setupTokenFromCookie(r *http.Request, name string, secure bool) string {
	c, err := r.Cookie(setupTokenCookieName(name, secure))
	if err != nil {
		return ""
	}
	return c.Value
}

// SetTenantCookie sets the current tenant info as JSON in a cookie.
// This cookie is deliberately NOT httpOnly: the frontend reads it to know which
// tenant is active. It holds only the tenant id/slug/role hint, never a
// credential — every request is authorized from the access token, so tampering
// with it grants nothing. Secure/SameSite follow the shared CookieConfig.
// The JSON format matches what frontend TenantProvider expects: {id, slug, role}
func SetTenantCookie(w http.ResponseWriter, tenantID, tenantSlug, role string, cfg CookieConfig) {
	// Create JSON data
	data := TenantCookieData{
		ID:   tenantID,
		Slug: tenantSlug,
		Role: rolekey.Key(role),
	}
	jsonBytes, err := json.Marshal(data)
	if err != nil {
		// Fallback to just tenant ID if JSON encoding fails
		jsonBytes = []byte(tenantID)
	}

	// URL encode the JSON to ensure it's safe for cookie storage
	encodedValue := url.QueryEscape(string(jsonBytes))

	// 30 days expiration
	expiresAt := time.Now().Add(30 * 24 * time.Hour)
	cookie := &http.Cookie{
		Name:     cfg.TenantCookieName,
		Value:    encodedValue,
		Path:     "/", // Available to all paths
		Domain:   cfg.Domain,
		Expires:  expiresAt,
		MaxAge:   int(30 * 24 * time.Hour.Seconds()),
		Secure:   cfg.Secure,
		HttpOnly: false, // Frontend needs to read this
		SameSite: cfg.SameSite,
	}
	http.SetCookie(w, cookie)
}

// ClearTenantCookie removes the tenant cookie.
func ClearTenantCookie(w http.ResponseWriter, cfg CookieConfig) {
	cookie := &http.Cookie{
		Name:     cfg.TenantCookieName,
		Value:    "",
		Path:     "/",
		Domain:   cfg.Domain,
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		Secure:   cfg.Secure,
		HttpOnly: false,
		SameSite: cfg.SameSite,
	}
	http.SetCookie(w, cookie)
}

// SetAccessTokenCookie sets the access token in an httpOnly cookie.
// This is used by endpoints that issue access tokens directly (e.g., accept invitation with refresh token).
func SetAccessTokenCookie(w http.ResponseWriter, token string, expiresAt time.Time, cfg CookieConfig) {
	cookie := &http.Cookie{
		Name:     cfg.AccessTokenCookieName,
		Value:    token,
		Path:     cfg.Path,
		Domain:   cfg.Domain,
		Expires:  expiresAt,
		MaxAge:   int(time.Until(expiresAt).Seconds()),
		Secure:   cfg.Secure,
		HttpOnly: true, // Prevents JavaScript access - XSS protection
		SameSite: cfg.SameSite,
	}
	http.SetCookie(w, cookie)
}
