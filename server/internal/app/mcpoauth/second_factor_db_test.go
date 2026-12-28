package mcpoauth_test

// An organization that starts to require two-factor sign-in: connections
// approved by someone without a second factor end, and none is made or
// renewed (docs/architecture/mcp-authorization.md). Against the real stores.

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type factorHarness struct {
	*harness
	auth     *auth.AuthService
	tenants  *tenant.TenantService
	sessions *postgres.SessionRepository
}

func newFactorHarness(t *testing.T) *factorHarness {
	t.Helper()
	h := newHarness(t)
	db := &postgres.DB{DB: h.db}
	sessions, orgs := postgres.NewSessionRepository(h.db), postgres.NewTenantRepository(db)
	a := auth.NewAuthService(postgres.NewUserRepository(db), sessions, postgres.NewRefreshTokenRepository(h.db), orgs, nil,
		config.AuthConfig{JWTSecret: "test-secret-test-secret-test-secret!", AccessTokenDuration: time.Minute,
			RefreshTokenDuration: time.Hour, SessionDuration: time.Hour}, logger.NewNop())
	cipher, err := crypto.NewCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	a.SetMFA(postgres.NewUserMFARepository(db), cipher, "OpenCTEM")
	a.SetMFAAccess(postgres.NewMFAAccessRepository(db))
	ts := tenant.NewTenantService(orgs, logger.NewNop())
	ts.SetFactorAccess(a)
	h.cfg.SecondFactor = a
	if h.svc, err = mcpoauth.NewService(h.cfg); err != nil {
		t.Fatal(err)
	}
	return &factorHarness{harness: h, auth: a, tenants: ts, sessions: sessions}
}

// person is a member who signs in with a password, or (idp) at the
// organization's own identity provider, with or without proof of a factor.
type signIn struct{ idp, evidence, enrolled bool }

func (h *factorHarness) person(role string, how signIn) (shared.ID, string) {
	h.t.Helper()
	id := h.member(h.tenant, role, "findings:read")
	if how.idp {
		h.exec(`UPDATE users SET auth_provider = 'oidc', password_hash = NULL WHERE id = $1`, id.String())
	} else {
		h.exec(`UPDATE users SET auth_provider = 'local', password_hash = 'x' WHERE id = $1`, id.String())
	}
	if how.enrolled {
		h.exec(`INSERT INTO user_mfa (user_id, secret_encrypted, enabled, enabled_at) VALUES ($1, 'x', true, NOW())`, id.String())
	}
	s, err := session.New(id, uuid.NewString(), "198.51.100.1", "test", time.Hour)
	if err != nil {
		h.t.Fatal(err)
	}
	if how.idp {
		s.SetAuthMethod(session.AuthMethodSSO)
		s.SetIDPTenant(shared.MustIDFromString(h.tenant))
		s.SetMFAEvidence(how.evidence)
	}
	if err := h.sessions.Create(context.Background(), s); err != nil {
		h.t.Fatal(err)
	}
	return id, s.ID().String()
}

func (h *factorHarness) connectFrom(user shared.ID, sessionID string) *mcpoauth.TokenResponse {
	h.t.Helper()
	tok, oerr := h.exchange(h.approveFrom(user, sessionID), verifier, nil)
	if oerr != nil {
		h.t.Fatalf("connect: %v", oerr)
	}
	return tok
}

func (h *factorHarness) approveFrom(user shared.ID, sessionID string) string {
	h.t.Helper()
	ctx := context.Background()
	id, aerr := h.svc.StartAuthorization(ctx, authorizeQuery(nil))
	if aerr != nil {
		h.t.Fatal(aerr)
	}
	to, err := h.svc.Approve(ctx, id, user, shared.MustIDFromString(h.tenant), mcpoauth.Actor{SessionID: sessionID})
	if err != nil {
		h.t.Fatal(err)
	}
	u, err := url.Parse(to)
	if err != nil {
		h.t.Fatal(err)
	}
	return u.Query().Get("code")
}

func (h *factorHarness) key(user shared.ID) string {
	id := uuid.NewString()
	h.exec(`INSERT INTO api_keys (id, tenant_id, user_id, name, key_hash, key_prefix, status)
		VALUES ($1, $2, $3, $4, $5, 'oct_x', 'active')`, id, h.tenant, user.String(), "k-"+id, "h-"+id)
	return id
}

func (h *factorHarness) keyStatus(id string) (s string) {
	h.t.Helper()
	if err := h.db.QueryRowContext(context.Background(), `SELECT status FROM api_keys WHERE id = $1`, id).Scan(&s); err != nil {
		h.t.Fatal(err)
	}
	return s
}

func (h *factorHarness) alive(tok *mcpoauth.TokenResponse) bool {
	_, err := h.principal(tok.AccessToken)
	return err == nil
}

var on = true

func TestTwoFactorRuleEndsConnections(t *testing.T) {
	h := newFactorHarness(t)
	ctx := context.Background()
	noFactor, s1 := h.person("member", signIn{})
	enrolled, s2 := h.person("member", signIn{enrolled: true})
	company, s3 := h.person("member", signIn{idp: true})
	a, b, c := h.connectFrom(noFactor, s1), h.connectFrom(enrolled, s2), h.connectFrom(company, s3)
	key, otherKey := h.key(noFactor), h.key(enrolled)
	// The same person in another organization, which has no such rule.
	h.join(h.other, noFactor.String(), "member")
	elsewhere := h.connect(noFactor, h.other)

	tid := shared.MustIDFromString(h.tenant)
	sec := tenant.UpdateSecuritySettingsInput{MFARequired: &on}
	conns, keys, err := h.tenants.TwoFactorImpact(ctx, tid, sec)
	if err != nil || conns != 1 || keys != 1 {
		t.Errorf("shown before turning it on: %d connections, %d keys, %v; want 1 and 1", conns, keys, err)
	}
	_, ended, err := h.tenants.SaveSecuritySettings(ctx, h.tenant, sec, audit.AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	if ended == nil || ended.Connections != 1 || ended.APIKeys != 0 || ended.Failed {
		t.Errorf("reported %+v, want 1 connection and no key", ended)
	}
	if h.alive(a) {
		t.Error("the connection of a person without a second factor still works")
	}
	if !h.alive(b) || !h.alive(c) || !h.alive(elsewhere) {
		t.Errorf("ended too much: enrolled %v, company sign-in %v, other organization %v", h.alive(b), h.alive(c), h.alive(elsewhere))
	}
	if h.keyStatus(key) != "active" {
		t.Error("an API key was revoked without being asked for")
	}
	// Asked for, and with the rule already on.
	sec.RevokeAPIKeysWithoutFactor = true
	if _, ended, err = h.tenants.SaveSecuritySettings(ctx, h.tenant, sec, audit.AuditContext{}); err != nil || ended == nil || ended.APIKeys != 1 {
		t.Errorf("keys asked for: %+v %v, want 1", ended, err)
	}
	if h.keyStatus(key) != "revoked" || h.keyStatus(otherKey) != "active" {
		t.Errorf("keys: %s and %s, want revoked and active", h.keyStatus(key), h.keyStatus(otherKey))
	}
}

// "For administrators" leaves members alone.
func TestTwoFactorRuleForAdministrators(t *testing.T) {
	h := newFactorHarness(t)
	admin, s1 := h.person("admin", signIn{})
	member, s2 := h.person("member", signIn{})
	a, m := h.connectFrom(admin, s1), h.connectFrom(member, s2)
	_, ended, err := h.tenants.SaveSecuritySettings(context.Background(), h.tenant,
		tenant.UpdateSecuritySettingsInput{MFARequiredForAdmins: &on}, audit.AuditContext{})
	if err != nil || ended == nil || ended.Connections != 1 {
		t.Errorf("ended %+v %v, want 1", ended, err)
	}
	if h.alive(a) || !h.alive(m) {
		t.Errorf("administrator %v, member %v; want ended and alive", h.alive(a), h.alive(m))
	}
}

// The rule was on before the upgrade: nothing ended the connections then, so
// the next refresh does. A connection cannot be made either.
func TestTwoFactorRuleAtRefreshAndCreation(t *testing.T) {
	rule := func(h *factorHarness, extra string) {
		h.exec(`UPDATE tenants SET settings = COALESCE(settings, '{}'::jsonb) || jsonb_build_object('security',
			COALESCE(settings->'security', '{}'::jsonb) || $2::jsonb) WHERE id = $1`, h.tenant, `{"mfa_required":true`+extra+`}`)
	}
	for name, tc := range map[string]struct {
		how    signIn
		legacy bool // approved before the proof was recorded
		extra  string
		want   bool
	}{
		"no factor":                              {signIn{}, false, "", false},
		"no factor, before the upgrade":          {signIn{}, true, "", false},
		"authenticator":                          {signIn{enrolled: true}, false, "", true},
		"authenticator, before the upgrade":      {signIn{enrolled: true}, true, "", true},
		"company sign-in":                        {signIn{idp: true}, false, "", true},
		"company sign-in, before the upgrade":    {signIn{idp: true}, true, "", true},
		"company sign-in must prove it, did not": {signIn{idp: true}, false, `,"sso_require_mfa_evidence":true`, false},
		"company sign-in must prove it, did":     {signIn{idp: true, evidence: true}, false, `,"sso_require_mfa_evidence":true`, true},
	} {
		t.Run(name, func(t *testing.T) {
			h := newFactorHarness(t)
			user, sid := h.person("member", tc.how)
			tok := h.connectFrom(user, sid)
			code := h.approveFrom(user, sid)
			if tc.legacy {
				h.exec(`UPDATE mcp_oauth_grants SET second_factor = '' WHERE user_id = $1`, user.String())
				h.exec(`UPDATE mcp_oauth_requests SET second_factor = '' WHERE user_id = $1`, user.String())
			}
			rule(h, tc.extra)
			if _, oerr := h.refresh(tok.RefreshToken, nil); (oerr == nil) != tc.want {
				t.Errorf("refresh: %v, want allowed %v", oerr, tc.want)
			} else if oerr != nil && oerr.Code != "invalid_grant" {
				t.Errorf("refresh refused with %s, want invalid_grant", oerr.Code)
			}
			if _, oerr := h.exchange(code, verifier, nil); (oerr == nil) != tc.want {
				t.Errorf("new connection: %v, want allowed %v", oerr, tc.want)
			}
		})
	}
}
