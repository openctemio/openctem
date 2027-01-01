package routes

// The whole way of an owner who has no password and no authenticator: the code
// mailed to the account, the authenticator, and the turn-on in one call, over
// HTTP with the real account service.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/ownersso"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/crypto"
	sessiondom "github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
	"github.com/openctemio/openctem/server/pkg/jwt"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/totp"
)

const testIssuer = "https://login.example.com/dir"

type setupMailbox struct {
	codes []string
	off   bool
}

func (m *setupMailbox) CanDeliverTo(context.Context, string) bool { return !m.off }

func (m *setupMailbox) SendSetupCodeEmail(_ context.Context, _, _, _, code string) error {
	m.codes = append(m.codes, code)
	return nil
}

func (m *setupMailbox) SendSetupCodeIssuedEmail(context.Context, string, string, string) error {
	return nil
}

// roomRunsOut admits the first askings and refuses the later ones: something
// changing between the cheap check and the write.
type roomRunsOut struct {
	nobodyNew
	left *int
}

func (r roomRunsOut) RoomForConnection(context.Context, shared.ID) error {
	if *r.left == 0 {
		return ssodraft.ErrChangeWaiting
	}
	*r.left--
	return nil
}

type turnOnRoutes struct {
	draftRoutes
	mail *setupMailbox
	// room is how many times the plan still admits a connection.
	room *int
}

func newTurnOnRoutes(t *testing.T) turnOnRoutes {
	t.Helper()
	savedFactor, savedOwn, savedStepUp := credentialFactorChecker, ownSignInChecker, stepUpChecker
	t.Cleanup(func() {
		credentialFactorChecker, ownSignInChecker, stepUpChecker = savedFactor, savedOwn, savedStepUp
	})
	mail := &setupMailbox{}
	room := 1 << 20
	var drafts *postgres.SSODraftRepository
	h := newChainHarness(t, func(hs *Handlers, db *postgres.DB, _ *adminconsole.Service) {
		log := logger.NewNop()
		tenants := postgres.NewTenantRepository(db)
		cfg := config.AuthConfig{JWTSecret: "test-secret-test-secret-test-secret!", AccessTokenDuration: time.Minute,
			RefreshTokenDuration: time.Hour, SessionDuration: time.Hour,
			MaxLoginAttempts: 5, LockoutDuration: 15 * time.Minute}
		accounts := authapp.NewAuthService(postgres.NewUserRepository(db), postgres.NewSessionRepository(db.DB),
			postgres.NewRefreshTokenRepository(db.DB), tenants,
			auditapp.NewAuditService(postgres.NewAuditRepository(db), log), cfg, log)
		cipher, err := crypto.NewCipher([]byte("0123456789abcdef0123456789abcdef"))
		if err != nil {
			t.Fatal(err)
		}
		accounts.SetMFA(postgres.NewUserMFARepository(db), cipher, "OpenCTEM")
		accounts.SetSetupCodeMailer(mail)
		accounts.SetIdentityStore(postgres.NewUserIdentityRepository(db))
		accounts.SetCompanySetupNotices(nil, tenants)
		drafts = postgres.NewSSODraftRepository(db)
		hs.LocalAuth = handler.NewLocalAuthHandler(accounts, nil, nil, cfg, log)
		hs.User = handler.NewUserHandler(nil, nil, nil, log)
		hs.OrganizationSSO = handler.NewOrganizationSSOHandler(ownersso.NewService(ownersso.Deps{
			Store:      postgres.NewSSODisconnectRepository(db),
			Usage:      postgres.NewConnectionUsageRepository(db),
			Locks:      postgres.NewSSOLockRepository(db),
			Drafts:     drafts,
			TurnOns:    postgres.NewSSOTurnOnRepository(db),
			Setup:      openSetup{},
			Proofs:     accounts,
			Tester:     startedTests{draft: new(shared.ID)},
			Sealer:     markedSealer{},
			Admissions: roomRunsOut{left: &room},
			AppURL:     "https://app.example.com",

			OrganizationLog: auditapp.NewAuditService(postgres.NewAuditRepository(db), log),
		}, log), log)
	})
	return turnOnRoutes{draftRoutes: draftRoutes{chainHarness: h, drafts: drafts}, mail: mail, room: &room}
}

// companyOwner is an owner of org who signs in only through a provider.
type companyOwner struct {
	h     turnOnRoutes
	id    string
	email string
	org   string
	token string
	// cookies is what the browser keeps between calls.
	cookies map[string]*http.Cookie
}

func (h turnOnRoutes) account() (string, string) {
	h.t.Helper()
	id := uuid.NewString()
	email := "company-" + id + "@example.com"
	h.exec(`INSERT INTO users (id, email, name, auth_provider) VALUES ($1, $2, 'Company owner', 'microsoft')`, id, email)
	h.exec(`INSERT INTO user_identities (user_id, issuer, subject, source) VALUES ($1, $2, $3, 'sso')`, id, testIssuer, id)
	h.t.Cleanup(func() {
		for _, q := range []string{
			`DELETE FROM audit_logs WHERE actor_id = $1`,
			`DELETE FROM sessions WHERE user_id = $1`,
			`DELETE FROM user_identities WHERE user_id = $1`,
			`DELETE FROM user_mfa WHERE user_id = $1`,
			`DELETE FROM tenant_members WHERE user_id = $1`,
			`DELETE FROM users WHERE id = $1`,
		} {
			_, _ = h.db.ExecContext(context.Background(), q, id)
		}
	})
	return id, email
}

func (h turnOnRoutes) join(userID, org, role string) {
	h.t.Helper()
	h.exec(`INSERT INTO tenant_members (id, user_id, tenant_id, role) VALUES ($1, $2, $3, $4)`,
		uuid.NewString(), userID, org, role)
}

// connection is one the platform administrator made.
func (h turnOnRoutes) connection(org, provider string) string {
	h.t.Helper()
	id := uuid.NewString()
	h.exec(`INSERT INTO tenant_identity_providers
		(id, tenant_id, provider, display_name, client_id, client_secret_encrypted, tenant_identifier, allowed_domains, is_active)
		VALUES ($1, $2, $3, 'Company', 'client-id', 'sealed:x', '0b3c6d4e-2a18-4f57-8c9a-5e21b7d04f33', '{example.com}', true)`,
		id, org, provider)
	return id
}

// signedIn gives an owner of org a session that came through connection of
// idpOrg, confirmed by the provider confirmedAgo ago.
func (h turnOnRoutes) signedIn(userID, email, org, idpOrg, connection string, confirmedAgo time.Duration) *companyOwner {
	h.t.Helper()
	return h.signedInAs("owner", userID, email, org, idpOrg, connection, confirmedAgo)
}

// signedInAs is signedIn for a member with another role.
func (h turnOnRoutes) signedInAs(role, userID, email, org, idpOrg, connection string, confirmedAgo time.Duration) *companyOwner {
	h.t.Helper()
	uid, _ := shared.IDFromString(userID)
	tid, _ := shared.IDFromString(idpOrg)
	s, err := sessiondom.New(uid, "tok-"+uuid.NewString(), "203.0.113.5", "test", time.Hour)
	if err != nil {
		h.t.Fatal(err)
	}
	s.SetAuthMethod(sessiondom.AuthMethodSSO)
	s.SetIDPTenant(tid)
	if connection != "" {
		cid, _ := shared.IDFromString(connection)
		s.SetIDPConnection(cid)
	}
	s.SetFederatedBinding(testIssuer, "", uuid.NewString())
	if err := postgres.NewSessionRepository(h.db).Create(context.Background(), s); err != nil {
		h.t.Fatal(err)
	}
	h.exec(`UPDATE sessions SET step_up_at = NOW() - make_interval(secs => $2) WHERE id = $1`,
		s.ID().String(), confirmedAgo.Seconds())
	tok, err := h.gen.GenerateTenantScopedAccessTokenWithPermissions(userID, email, "Company owner", s.ID().String(),
		jwt.TenantMembership{TenantID: org, Role: role}, nil, true, 0, "sso")
	if err != nil {
		h.t.Fatal(err)
	}
	return &companyOwner{h: h, id: userID, email: email, org: org, token: tok.AccessToken, cookies: map[string]*http.Cookie{}}
}

// soleOwner is the only owner of a new organization whose connection of
// provider they signed in through.
func (h turnOnRoutes) soleOwner(provider string) (*companyOwner, string) {
	h.t.Helper()
	org := h.organization(0)
	conn := h.connection(org, provider)
	uid, email := h.account()
	h.join(uid, org, "owner")
	return h.signedIn(uid, email, org, org, conn, time.Minute), conn
}

func (o *companyOwner) send(method, path, body string) (int, map[string]any) {
	o.h.t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), method, o.h.srv.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+o.token)
	for _, c := range o.cookies {
		req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		o.h.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	for _, c := range resp.Cookies() {
		if c.MaxAge < 0 || c.Value == "" {
			delete(o.cookies, c.Name)
			continue
		}
		o.cookies[c.Name] = c
	}
	raw, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(raw), ssoSecret) {
		o.h.t.Errorf("%s %s answered the client secret", method, path)
	}
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

// expect sends and checks the status and the error code.
func (o *companyOwner) expect(name, method, path, body string, status int, code string) map[string]any {
	o.h.t.Helper()
	got, out := o.send(method, path, body)
	if got != status || (code != "" && out["code"] != code) {
		o.h.t.Fatalf("%s: status %d, want %d %s: %v", name, got, status, code, out)
	}
	return out
}

// prepared stores a draft and records a passed test of it by account.
func (o *companyOwner) prepared(testedBy, account string) string {
	o.h.t.Helper()
	out := o.expect("prepare", http.MethodPost, ssoBase+"/drafts", ssoEntraBody, http.StatusCreated, "")
	id, _ := out["id"].(string)
	o.passed(id, testedBy, account)
	return id
}

func (o *companyOwner) passed(draft, testedBy, account string) {
	o.h.t.Helper()
	tid, _ := shared.IDFromString(o.org)
	did, _ := shared.IDFromString(draft)
	by, _ := shared.IDFromString(testedBy)
	ok, err := o.h.drafts.RecordPass(context.Background(), tid, did, 1,
		ssodraft.Test{By: by, Account: account, At: time.Now()})
	if err != nil || !ok {
		o.h.t.Fatalf("record a pass: %v %v", ok, err)
	}
}

func (o *companyOwner) review(draft string) string {
	o.h.t.Helper()
	out := o.expect("review", http.MethodGet, ssoBase+"/drafts/"+draft+"/review", "", http.StatusOK, "")
	seen, _ := out["seen"].(string)
	return seen
}

// authenticator sets one up with the mailed code and answers its secret. It
// stays pending until a code of it is sent.
func (o *companyOwner) authenticator() string {
	o.h.t.Helper()
	o.expect("mail a code", http.MethodPost, "/api/v1/me/2fa/email-code", "", http.StatusAccepted, "")
	code := o.h.mail.codes[len(o.h.mail.codes)-1]
	out := o.expect("set up", http.MethodPost, "/api/v1/users/me/2fa/setup",
		`{"email_code":"`+code+`"}`, http.StatusOK, "")
	secret, _ := out["secret"].(string)
	if secret == "" {
		o.h.t.Fatalf("no secret: %v", out)
	}
	return secret
}

func (o *companyOwner) turnOn(name, draft, seen, code string, setUp bool, status int, want string) map[string]any {
	o.h.t.Helper()
	body := `{"revision":1,"seen":"` + seen + `","totp":"` + code + `"`
	if setUp {
		body += `,"set_up":true`
	}
	return o.expect(name, http.MethodPost, ssoBase+"/drafts/"+draft+"/turn-on", body+"}", status, want)
}

func (o *companyOwner) hasAuthenticator() bool {
	o.h.t.Helper()
	var enabled bool
	err := o.h.db.QueryRowContext(context.Background(),
		`SELECT enabled FROM user_mfa WHERE user_id = $1`, o.id).Scan(&enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return false
	}
	if err != nil {
		o.h.t.Fatal(err)
	}
	return enabled
}

// way is what the settings page says the owner would be asked for.
func (o *companyOwner) way() map[string]any {
	o.h.t.Helper()
	out := o.expect("read the settings", http.MethodGet, ssoBase, "", http.StatusOK, "")
	way, _ := out["turn_on"].(map[string]any)
	return way
}

func checkWay(t *testing.T, name string, got, want map[string]any) {
	t.Helper()
	for _, field := range []string{"way", "first", "reason", "sign_in_first", "another_owner_can"} {
		g, w := got[field], want[field]
		if field == "sign_in_first" || field == "another_owner_can" {
			g, w = g == true, w == true
		}
		if g != w {
			t.Errorf("%s: %s is %v, want %v (%v)", name, field, g, w, got)
		}
	}
}

func current(t *testing.T, secret string) string {
	t.Helper()
	code, err := totp.Code(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// wrong is a code that is not the current one.
func wrong(code string) string {
	if code[0] == '0' {
		return "1" + code[1:]
	}
	return "0" + code[1:]
}

// The only owner turns the connection on alone, setting the authenticator up
// in the same call.
func TestSoleOwner_TurnsOnAlone(t *testing.T) {
	h := newTurnOnRoutes(t)
	o, _ := h.soleOwner("entra_id")
	draft := o.prepared(o.id, o.email)
	seen := o.review(draft)
	checkWay(t, "before", o.way(), map[string]any{"way": "set_up", "first": "mail"})
	secret := o.authenticator()
	code := current(t, secret)

	// Every cheap refusal comes before the authenticator is touched.
	out := o.turnOn("not asked to set up", draft, seen, code, false, http.StatusForbidden, "TWO_FACTOR_NEEDED")
	details, _ := out["details"].(map[string]any)
	checkWay(t, "refusal", details, map[string]any{"way": "set_up", "first": "mail"})
	o.turnOn("another review", draft, "not what was shown", code, true, http.StatusConflict, "DRAFT_CHANGED")
	o.turnOn("a wrong code", draft, seen, wrong(code), true, http.StatusForbidden, "STEP_UP_FAILED")
	if o.hasAuthenticator() {
		t.Fatal("a refused call activated the authenticator")
	}

	done := o.turnOn("turn on", draft, seen, code, true, http.StatusOK, "")
	connection, _ := done["connection"].(map[string]any)
	codes, _ := done["recovery_codes"].([]any)
	if connection["on"] != true || connection["set_by"] != "organization" || len(codes) == 0 || done["refused"] != nil {
		t.Fatalf("turned on: %v", done)
	}
	if !o.hasAuthenticator() || len(o.cookies) != 0 {
		t.Errorf("authenticator %v, cookies left %d", o.hasAuthenticator(), len(o.cookies))
	}
	// TestTurnOn_SetUpInOneCall: pressed twice.
	o.turnOn("pressed twice", draft, seen, code, true, http.StatusNotFound, "")
}

// A refusal at the very end keeps the authenticator and hands over the
// recovery codes.
func TestTurnOn_SetUpInOneCall_LateRefusal(t *testing.T) {
	h := newTurnOnRoutes(t)
	o, _ := h.soleOwner("okta")
	draft := o.prepared(o.id, o.email)
	seen := o.review(draft)
	secret := o.authenticator()
	*h.room = 1 // the cheap check is admitted, the write is not

	done := o.turnOn("turn on", draft, seen, current(t, secret), true, http.StatusOK, "")
	codes, _ := done["recovery_codes"].([]any)
	if done["connection"] != nil || done["refused"] != "SSO_CHANGE_WAITING" || len(codes) == 0 {
		t.Fatalf("late refusal: %v", done)
	}
	if !o.hasAuthenticator() || h.count(o.org) != 1 {
		t.Errorf("authenticator %v, drafts %d", o.hasAuthenticator(), h.count(o.org))
	}
}

// An owner whose authenticator counts in another organization adds it here in
// the same call. A refusal at the very end says that it was added.
func TestTurnOn_AddedAuthenticator_LateRefusal(t *testing.T) {
	h := newTurnOnRoutes(t)
	o, _ := h.soleOwner("okta")
	draft := o.prepared(o.id, o.email)
	seen := o.review(draft)
	e := o.enroll()
	elsewhere := h.organization(0)
	h.exec(`UPDATE user_mfa_organizations SET tenant_id = $2 WHERE user_id = $1`, o.id, elsewhere)
	*h.room = 1 // the cheap check is admitted, the write is not

	done := o.turnOn("turn on", draft, seen, e.next(t), true, http.StatusOK, "")
	if done["connection"] != nil || done["refused"] != "SSO_CHANGE_WAITING" ||
		done["authenticator_activated"] != true || done["recovery_codes"] != nil {
		t.Fatalf("late refusal: %v", done)
	}
	if n := h.number(`SELECT count(*) FROM user_mfa_organizations WHERE user_id = $1 AND tenant_id = $2`, o.id, o.org); n != 1 {
		t.Errorf("listed here %d times", n)
	}
}

// A sole owner replacing the connection they signed in through tests it with
// their own account.
func TestTurnOn_OnlyOwnerTestsReplacement(t *testing.T) {
	h := newTurnOnRoutes(t)
	o, _ := h.soleOwner("entra_id")
	admin, _ := h.account()
	h.join(admin, o.org, "admin")
	draft := o.prepared(admin, "someone@example.com")
	secret := o.authenticator()

	byYou := func(name string) {
		t.Helper()
		out := o.turnOn(name, draft, o.review(draft), current(t, secret), true, http.StatusConflict, "TEST_NEEDED")
		if d, _ := out["details"].(map[string]any); d["by"] != "you" {
			t.Fatalf("%s: details %v", name, out["details"])
		}
	}
	byYou("tested by an administrator")
	o.passed(draft, o.id, "another@example.com")
	byYou("tested with another account")
	if o.hasAuthenticator() {
		t.Fatal("a refused call activated the authenticator")
	}

	// A second owner can put it right, so the rule no longer applies.
	other, _ := h.account()
	h.join(other, o.org, "owner")
	o.turnOn("two owners", draft, o.review(draft), current(t, secret), true, http.StatusOK, "")
}

// The sole owner of an organization who came in through another one's
// connection is told why, and nothing is set up for them here.
func TestSoleOwner_FromAnotherOrganization(t *testing.T) {
	h := newTurnOnRoutes(t)
	a := h.organization(0)
	conn := h.connection(a, "entra_id")
	b := h.organization(0)
	uid, email := h.account()
	h.join(uid, a, "member")
	h.join(uid, b, "owner")
	o := h.signedIn(uid, email, b, a, conn, time.Minute)
	draft := o.prepared(o.id, o.email)
	seen := o.review(draft)

	want := map[string]any{"way": "platform", "reason": "other_organization"}
	checkWay(t, "settings", o.way(), want)
	out := o.turnOn("turn on", draft, seen, "123456", true, http.StatusForbidden, "TWO_FACTOR_NEEDED")
	details, _ := out["details"].(map[string]any)
	checkWay(t, "refusal", details, want)
	o.expect("no code is mailed", http.MethodPost, "/api/v1/me/2fa/email-code", "",
		http.StatusConflict, "SETUP_CODE_NEEDED")
	if o.hasAuthenticator() || len(h.mail.codes) != 0 {
		t.Fatal("something was set up or mailed")
	}
}

// Every way the settings page can name.
func TestTwoFactorNeeded_SaysTheWay(t *testing.T) {
	h := newTurnOnRoutes(t)
	o, conn := h.soleOwner("entra_id")
	checkWay(t, "company owner", o.way(), map[string]any{"way": "set_up", "first": "mail"})

	old := h.signedIn(o.id, o.email, o.org, o.org, conn, time.Hour)
	checkWay(t, "an older sign-in", old.way(), map[string]any{"way": "set_up", "first": "mail", "sign_in_first": true})

	h.mail.off = true
	checkWay(t, "no mail", o.way(), map[string]any{"way": "platform", "reason": "no_mail"})
	h.mail.off = false

	other, _ := h.account()
	h.join(other, o.org, "owner")
	h.exec(`INSERT INTO user_mfa (user_id, enabled, secret_encrypted) VALUES ($1, true, 'x')`, other)
	checkWay(t, "another owner has a code", o.way(),
		map[string]any{"way": "set_up", "first": "mail", "another_owner_can": true})

	secret := o.authenticator()
	o.expect("enable", http.MethodPost, "/api/v1/users/me/2fa/enable",
		`{"code":"`+current(t, secret)+`"}`, http.StatusOK, "")
	// Without a password, a lost phone is replaced after a mailed code.
	checkWay(t, "with an authenticator", o.way(), map[string]any{"way": "code", "first": "mail"})

	password, _ := h.account()
	h.exec(`UPDATE users SET auth_provider = 'local', password_hash = 'hash' WHERE id = $1`, password)
	h.exec(`DELETE FROM user_identities WHERE user_id = $1`, password)
	h.join(password, o.org, "owner")
	p := h.signedIn(password, "p@example.com", o.org, o.org, conn, time.Minute)
	checkWay(t, "an account with a password", p.way(),
		map[string]any{"way": "set_up", "first": "password", "another_owner_can": true})
}
