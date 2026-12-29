package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/samlprovider"
	samldom "github.com/openctemio/openctem/server/pkg/domain/samlprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssolock"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type lastProvider struct{ oneProvider }

func (lastProvider) Delete(context.Context, string, string) error {
	return identityprovider.ErrLastConnection
}

func (lastProvider) Update(context.Context, *identityprovider.IdentityProvider) error {
	return identityprovider.ErrLastConnection
}

type lastSAML struct{ samlprovider.Repository }

func (lastSAML) Delete(context.Context, shared.ID) error { return identityprovider.ErrLastConnection }

// Every way to remove a connection answers the refusal alike, with a code the
// web can explain, never as a server error.
func TestLastConnection_AnswersConflict(t *testing.T) {
	tenantID, log := shared.NewID(), logger.NewNop()
	ip := identityprovider.New(shared.NewID().String(), tenantID.String(), identityprovider.ProviderGoogleWorkspace, "Google", "c", "enc")
	sso := auth.NewSSOService(lastProvider{oneProvider{ip: ip}}, nil, nil, nil, nil, crypto.NewNoOpEncryptor(),
		config.AuthConfig{JWTSecret: strings.Repeat("s", 32)}, log)
	ssoH := NewSSOHandler(sso, log)
	samlH := NewSAMLHandler(auth.NewSAMLService(lastSAML{}, nil, sso, log), CookieConfig{}, "https://app.example.com", log)
	changeH := NewSSOChangeHandler(nil, nil, log)

	for name, call := range map[string]http.HandlerFunc{
		"delete OpenID Connect":   ssoH.DeleteProvider,
		"turn off OpenID Connect": ssoH.UpdateProvider,
		"delete SAML":             samlH.DeleteConfig,
		"turn off SAML": func(w http.ResponseWriter, _ *http.Request) {
			samlH.writeSetError(w, identityprovider.ErrLastConnection)
		},
		"approve a change": func(w http.ResponseWriter, _ *http.Request) {
			changeH.writeDecideError(w, identityprovider.ErrLastConnection)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/x", strings.NewReader(`{"is_active":false}`))
			r.SetPathValue("id", ip.ID())
			r = r.WithContext(context.WithValue(r.Context(), middleware.TenantIDKey, tenantID.String()))
			w := httptest.NewRecorder()
			call(w, r)
			if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"LAST_SSO_CONNECTION"`) {
				t.Errorf("%d %s, want 409 LAST_SSO_CONNECTION", w.Code, w.Body)
			}
		})
	}
}

type lockedProvider struct{ oneProvider }

func (lockedProvider) Create(context.Context, *identityprovider.IdentityProvider) error {
	return ssolock.ErrLocked
}

func (lockedProvider) Update(context.Context, *identityprovider.IdentityProvider) error {
	return ssolock.ErrLocked
}

// Every write refused while the sign-in of an organization is locked answers
// alike, with a code the web can explain.
func TestLocked_AnswersConflict(t *testing.T) {
	tenantID, log := shared.NewID(), logger.NewNop()
	ip := identityprovider.New(shared.NewID().String(), tenantID.String(), identityprovider.ProviderGoogleWorkspace, "Google", "c", "enc")
	ssoH := NewSSOHandler(auth.NewSSOService(lockedProvider{oneProvider{ip: ip}}, nil, nil, nil, nil, crypto.NewNoOpEncryptor(),
		config.AuthConfig{JWTSecret: strings.Repeat("s", 32)}, log), log)
	samlH, changeH := NewSAMLHandler(nil, CookieConfig{}, "https://app.example.com", log), NewSSOChangeHandler(nil, nil, log)

	for name, call := range map[string]http.HandlerFunc{
		"turn on OpenID Connect": ssoH.UpdateProvider,
		"add OpenID Connect":     func(w http.ResponseWriter, _ *http.Request) { ssoH.handleAdminError(w, ssolock.ErrLocked) },
		"save SAML":              func(w http.ResponseWriter, _ *http.Request) { samlH.writeSetError(w, ssolock.ErrLocked) },
		"approve a change":       func(w http.ResponseWriter, _ *http.Request) { changeH.writeDecideError(w, ssolock.ErrLocked) },
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/x", strings.NewReader(`{"is_active":true}`))
			r.SetPathValue("id", ip.ID())
			r = r.WithContext(context.WithValue(r.Context(), middleware.TenantIDKey, tenantID.String()))
			w := httptest.NewRecorder()
			call(w, r)
			if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"SSO_LOCKED"`) {
				t.Errorf("%d %s, want 409 SSO_LOCKED", w.Code, w.Body)
			}
		})
	}
}

// An edit of a SAML connection that was removed is refused, not an error and not a
// new connection.
func TestRemovedSAML_EditIsRefused(t *testing.T) {
	log := logger.NewNop()
	for name, tc := range map[string]struct {
		write func(http.ResponseWriter)
		want  int
	}{
		"save": {func(w http.ResponseWriter) {
			NewSAMLHandler(nil, CookieConfig{}, "", log).writeSetError(w, samldom.ErrNotFound)
		}, http.StatusNotFound},
		"approve": {func(w http.ResponseWriter) {
			NewSSOChangeHandler(nil, nil, log).writeDecideError(w, samldom.ErrNotFound)
		}, http.StatusConflict},
	} {
		w := httptest.NewRecorder()
		tc.write(w)
		if w.Code != tc.want {
			t.Errorf("%s: %d %s, want %d", name, w.Code, w.Body, tc.want)
		}
	}
}
