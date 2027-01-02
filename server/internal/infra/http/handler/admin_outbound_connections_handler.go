package handler

// Outbound connections (console Settings > Outbound connections): how the
// platform's own outbound requests leave the server, directly or through a
// proxy, per destination type. Design:
// docs/architecture/outbound-requests.md, "Outbound proxy".

import (
	"errors"
	"net/http"
	"time"

	"github.com/openctemio/openctem/server/internal/app/outboundproxy"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// Error codes of the outbound connections setting.
const (
	// CodeOutboundInvalid: the setting is refused; details.reason says why.
	CodeOutboundInvalid apierror.Code = "OUTBOUND_SETTING_INVALID"
	// CodeOutboundTestURL: the test address is not an https URL.
	CodeOutboundTestURL apierror.Code = "OUTBOUND_TEST_URL_INVALID"
	// CodeOutboundNoKey: a proxy password needs APP_ENCRYPTION_KEY.
	CodeOutboundNoKey apierror.Code = "OUTBOUND_PASSWORD_NEEDS_KEY"
)

// OutboundProxy is one proxy, without its password.
type OutboundProxy struct {
	ID          string `json:"id"`
	URL         string `json:"url"`
	Username    string `json:"username,omitempty"`
	PasswordSet bool   `json:"password_set"`
	// DecidesByName: on the answering server the proxy refused an address and
	// accepted the name, and is asked by name.
	DecidesByName bool `json:"decides_by_name,omitempty"`
}

// OutboundClassStatus is one destination type's outcomes on the answering
// server.
type OutboundClassStatus struct {
	LastSuccess string `json:"last_success,omitempty"`
	LastFailure string `json:"last_failure,omitempty"`
	// LastProblem: dns, lookup_not_allowed, blocked, proxy_unreachable,
	// proxy_auth, proxy_auth_windows, proxy_refused, tls_untrusted, timeout,
	// unreachable, failed.
	LastProblem string `json:"last_problem,omitempty"`
	OK24h       int    `json:"ok_24h"`
	Failed24h   int    `json:"failed_24h"`
}

// OutboundClass is one destination type.
type OutboundClass struct {
	// Class: source_control, ai, ticketing, imports, notifications,
	// identity, public_data, other.
	Class string `json:"class"`
	// Route: default, direct or a proxy id (the saved choice).
	Route string `json:"route"`
	// InForce: the proxy the answering server uses now (scheme://host:port),
	// empty for direct.
	InForce       string              `json:"in_force"`
	KnownServices []string            `json:"known_services"`
	ProbeURL      string              `json:"probe_url"`
	Status        OutboundClassStatus `json:"status"`
}

// OutboundCACert is one certificate of the CA bundle.
type OutboundCACert struct {
	Subject  string `json:"subject"`
	NotAfter string `json:"not_after"`
	SHA256   string `json:"sha256"`
}

// OutboundEnvWarning is an entry of the server's NO_PROXY that was not
// understood.
type OutboundEnvWarning struct {
	Variable string `json:"variable"`
	// Entry: as written; "(hidden)" when it holds a sign-in.
	Entry  string `json:"entry"`
	Reason string `json:"reason"`
}

// OutboundConnectionsResponse is the setting.
type OutboundConnectionsResponse struct {
	// Mode: environment (the server environment's proxy applies) or console.
	Mode string `json:"mode"`
	// InForceSource: none, environment or console.
	InForceSource string          `json:"in_force_source"`
	Proxies       []OutboundProxy `json:"proxies"`
	// Default: the proxy id every type follows by default, empty for direct.
	Default     string           `json:"default"`
	NoProxy     []string         `json:"no_proxy"`
	ProxyLookup []string         `json:"proxy_lookup"`
	CABundle    string           `json:"ca_bundle"`
	CACerts     []OutboundCACert `json:"ca_certs"`
	Classes     []OutboundClass  `json:"classes"`
	// Environment: the proxies of the server environment by id (read only).
	Environment map[string]string `json:"environment"`
	// EnvironmentWarnings: ignored entries of the server's NO_PROXY; empty
	// when the console setting is in force.
	EnvironmentWarnings []OutboundEnvWarning `json:"environment_warnings"`
	// StoredInvalid: the saved value cannot be used; connections it sends
	// through a proxy are on hold.
	StoredInvalid bool `json:"stored_invalid"`
	// State: ok, passwords_unreadable, invalid or not_read_yet.
	State string `json:"state"`
	// HeldClasses: the destination types on hold on the answering server.
	HeldClasses    []string `json:"held_classes"`
	RefreshSeconds int      `json:"refresh_seconds"`
	MaxProxies     int      `json:"max_proxies"`
	Version        int      `json:"version"`
	SettingChange
}

// OutboundProxyInput is one proxy of a change.
type OutboundProxyInput struct {
	ID       string `json:"id"`
	URL      string `json:"url"`
	Username string `json:"username,omitempty"`
	// Password: a new password; empty keeps the saved one.
	Password      string `json:"password,omitempty"` //nolint:gosec // G117: write-only input
	ClearPassword bool   `json:"clear_password,omitempty"`
}

// OutboundConnectionsInput is the setting of a change or a test.
type OutboundConnectionsInput struct {
	Mode        string               `json:"mode"`
	Proxies     []OutboundProxyInput `json:"proxies"`
	Default     string               `json:"default"`
	Routes      map[string]string    `json:"routes"`
	NoProxy     []string             `json:"no_proxy"`
	ProxyLookup []string             `json:"proxy_lookup"`
	CABundle    string               `json:"ca_bundle"`
}

// UpdateOutboundConnectionsRequest replaces the setting.
type UpdateOutboundConnectionsRequest struct {
	OutboundConnectionsInput
	Reason  string `json:"reason"`
	Version int    `json:"version"`
}

// TestOutboundConnectionRequest is a connection test.
type TestOutboundConnectionRequest struct {
	Class string `json:"class"`
	// URL: an https address; empty tries the type's default address.
	URL string `json:"url,omitempty"`
	// Draft: settings not saved yet to test instead of the saved ones.
	Draft *OutboundConnectionsInput `json:"draft,omitempty"`
}

// TestOutboundConnectionResponse is how the test went.
type TestOutboundConnectionResponse struct {
	// Result: ok or a problem code (see OutboundClassStatus.LastProblem).
	Result string `json:"result"`
	// Status: the HTTP status the destination answered (result ok).
	Status int `json:"status,omitempty"`
	// Route: the proxy used (scheme://host:port), empty for direct.
	Route     string `json:"route"`
	ElapsedMS int64  `json:"elapsed_ms"`
}

func outboundInput(in OutboundConnectionsInput) outboundproxy.Input {
	out := outboundproxy.Input{Mode: in.Mode, Default: in.Default, Routes: in.Routes, NoProxy: in.NoProxy,
		ProxyLookup: in.ProxyLookup, CABundle: in.CABundle}
	for _, p := range in.Proxies {
		out.Proxies = append(out.Proxies, outboundproxy.ProxyInput{ID: p.ID, URL: p.URL, Username: p.Username,
			Password: p.Password, ClearPassword: p.ClearPassword})
	}
	return out
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (h *AdminPlatformSettingsHandler) outboundResponse(r *http.Request, v outboundproxy.View) OutboundConnectionsResponse {
	out := OutboundConnectionsResponse{Mode: v.Mode, InForceSource: v.InForceSource, Default: v.Default, NoProxy: v.NoProxy,
		ProxyLookup: v.ProxyLookup, CABundle: v.CABundle, Environment: v.Environment, StoredInvalid: v.StoredInvalid,
		State: v.State, HeldClasses: make([]string, 0, len(v.HeldClasses)),
		RefreshSeconds: int(outboundproxy.RefreshInterval.Seconds()), MaxProxies: httpsec.MaxRouteProxies,
		Version: v.Meta.Version, Proxies: make([]OutboundProxy, 0, len(v.Proxies)),
		CACerts: make([]OutboundCACert, 0, len(v.CACerts)), Classes: make([]OutboundClass, 0, len(v.Classes)),
		SettingChange: h.change(r.Context(), v.Meta.UpdatedAt, v.Meta.UpdatedBy)}
	for _, c := range v.HeldClasses {
		out.HeldClasses = append(out.HeldClasses, string(c))
	}
	out.EnvironmentWarnings = make([]OutboundEnvWarning, 0, len(v.EnvironmentWarnings))
	for _, w := range v.EnvironmentWarnings {
		out.EnvironmentWarnings = append(out.EnvironmentWarnings, OutboundEnvWarning(w))
	}
	for _, p := range v.Proxies {
		out.Proxies = append(out.Proxies, OutboundProxy{ID: p.ID, URL: p.URL, Username: p.Username, PasswordSet: p.PasswordSet, DecidesByName: p.DecidesByName})
	}
	for _, c := range v.CACerts {
		out.CACerts = append(out.CACerts, OutboundCACert{Subject: c.Subject, NotAfter: c.NotAfter, SHA256: c.SHA256})
	}
	for _, c := range v.Classes {
		out.Classes = append(out.Classes, OutboundClass{Class: string(c.Class), Route: c.Route, InForce: c.InForce,
			KnownServices: c.KnownServices, ProbeURL: c.ProbeURL, Status: OutboundClassStatus{
				LastSuccess: formatTime(c.Status.LastSuccess), LastFailure: formatTime(c.Status.LastFailure),
				LastProblem: c.Status.LastProblem, OK24h: c.Status.OK24h, Failed24h: c.Status.Failed24h}})
	}
	if out.Environment == nil {
		out.Environment = map[string]string{}
	}
	return out
}

// writeOutboundError answers a refused setting; false when err is not one.
func writeOutboundError(w http.ResponseWriter, err error) bool {
	var ie *outboundproxy.InvalidError
	switch {
	case errors.As(err, &ie):
		apierror.New(http.StatusBadRequest, CodeOutboundInvalid, "The outbound connection settings are not valid").
			WithDetails(map[string]any{formReason: ie.Reason}).WriteJSON(w)
	case errors.Is(err, outboundproxy.ErrBadMode), errors.Is(err, outboundproxy.ErrBadClass):
		apierror.New(http.StatusBadRequest, CodeOutboundInvalid, "The outbound connection settings are not valid").
			WithDetails(map[string]any{formReason: "unknown mode or destination type"}).WriteJSON(w)
	case errors.Is(err, outboundproxy.ErrNoEncryptor):
		apierror.New(http.StatusConflict, CodeOutboundNoKey, "A proxy password needs APP_ENCRYPTION_KEY on the server").WriteJSON(w)
	case errors.Is(err, httpsec.ErrProbeURL):
		apierror.New(http.StatusBadRequest, CodeOutboundTestURL, "Enter an https:// address to test").WriteJSON(w)
	default:
		return false
	}
	return true
}

// GetOutboundConnections returns the outbound connections setting.
// @Summary      Get the outbound connections
// @Description  How the platform's own outbound requests (code hosts, AI providers, ticketing, imports, webhooks and chat, sign-in providers, feeds and updates) leave the server: the saved proxies (passwords never returned, only whether one is set), the route of each destination type and what the answering server uses now, the server environment's proxy, and each type's recent outcomes on the answering server. Any administrator.
// @Tags         Admin System
// @Produce      json
// @Success      200  {object}  OutboundConnectionsResponse
// @Security     AdminAuth
// @Router       /admin/settings/outbound-connections [get]
func (h *AdminPlatformSettingsHandler) GetOutboundConnections(w http.ResponseWriter, r *http.Request) {
	v, err := h.OutboundProxy.Get(r.Context())
	if err != nil {
		h.writeSettingError(w, "outbound connections", err)
		return
	}
	writeJSON(w, http.StatusOK, h.outboundResponse(r, v))
}

// UpdateOutboundConnections replaces the outbound connections setting.
// @Summary      Change the outbound connections
// @Description  Saves the proxies (http, https or socks5; at most 4; an empty password keeps the saved one), the default route, each destination type's route (default, direct or a proxy id), the addresses reached directly, the names the proxy may look up and the CA bundle trusted on proxied connections. Mode environment goes back to the server environment's proxy. Routes every organization's outbound requests: platform owner permission (platform.settings.network), a fresh step-up and a reason. Applied at once on the answering server and within refresh_seconds on the others. Audited critical (passwords recorded as changed or not, the CA bundle by subject and fingerprint); every administrator is told.
// @Tags         Admin System
// @Accept       json
// @Produce      json
// @Param        request  body      UpdateOutboundConnectionsRequest  true  "Setting"
// @Success      200  {object}  OutboundConnectionsResponse
// @Failure      400  {object}  apierror.Error "OUTBOUND_SETTING_INVALID (details: reason) or a missing reason"
// @Failure      409  {object}  apierror.Error "a stale version, or OUTBOUND_PASSWORD_NEEDS_KEY"
// @Security     AdminAuth
// @Router       /admin/settings/outbound-connections [put]
func (h *AdminPlatformSettingsHandler) UpdateOutboundConnections(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	var req UpdateOutboundConnectionsRequest
	if !decodeSetting(w, r, &req) {
		return
	}
	v, err := h.OutboundProxy.Update(r.Context(), actor, outboundInput(req.OutboundConnectionsInput), req.Reason, req.Version,
		middleware.ClientIP(r), r.UserAgent())
	if err != nil {
		if writeOutboundError(w, err) {
			return
		}
		h.writeSettingError(w, "outbound connections", err)
		return
	}
	writeJSON(w, http.StatusOK, h.outboundResponse(r, v))
}

// TestOutboundConnection tries one destination through a type's route.
// @Summary      Test an outbound connection
// @Description  Sends one GET to an https address (default: a well-known address of the destination type) through the route the type takes, under the saved settings or the draft given, and reports the outcome as a code: ok (with the HTTP status), dns, lookup_not_allowed, blocked, proxy_unreachable, proxy_auth, proxy_auth_windows, proxy_refused, tls_untrusted, timeout, unreachable or failed. The body, the resolved addresses and every credential stay out of the answer. Changes nothing. Platform owner permission (platform.settings.network); a few per minute per administrator.
// @Tags         Admin System
// @Accept       json
// @Produce      json
// @Param        request  body      TestOutboundConnectionRequest  true  "Test"
// @Success      200  {object}  TestOutboundConnectionResponse
// @Failure      400  {object}  apierror.Error "OUTBOUND_TEST_URL_INVALID or OUTBOUND_SETTING_INVALID"
// @Failure      429  {object}  apierror.Error
// @Security     AdminAuth
// @Router       /admin/settings/outbound-connections/test [post]
func (h *AdminPlatformSettingsHandler) TestOutboundConnection(w http.ResponseWriter, r *http.Request) {
	var req TestOutboundConnectionRequest
	if !decodeSetting(w, r, &req) {
		return
	}
	in := outboundproxy.TestInput{Class: httpsec.Class(req.Class), URL: req.URL}
	if req.Draft != nil {
		d := outboundInput(*req.Draft)
		in.Draft = &d
	}
	res, err := h.OutboundProxy.Test(r.Context(), in)
	if err != nil {
		if writeOutboundError(w, err) {
			return
		}
		h.writeSettingError(w, "outbound connections", err)
		return
	}
	writeJSON(w, http.StatusOK, TestOutboundConnectionResponse{Result: string(res.Problem), Status: res.Status,
		Route: res.Route, ElapsedMS: res.Elapsed.Milliseconds()})
}
