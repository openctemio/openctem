package routes

// What guards turning on and disconnecting, over HTTP with the real account
// service: the codes, the passwords and the lockout are its own.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/password"
	"github.com/openctemio/openctem/server/pkg/totp"
)

// enrolled is an authenticator that is on: what a person can type with it.
type enrolled struct {
	secret string
	// used is the code that turned it on.
	used     string
	recovery []string
}

// next is a code not used yet: the one of the following period.
func (e enrolled) next(t *testing.T) string {
	t.Helper()
	code, err := totp.Code(e.secret, time.Now().Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// passwordOwner adds an owner of org with a password: a way in that stays when
// a connection goes.
func (h turnOnRoutes) passwordOwner(org string) {
	h.t.Helper()
	uid, _ := h.account()
	h.exec(`UPDATE users SET auth_provider = 'local', password_hash = 'hash' WHERE id = $1`, uid)
	h.exec(`DELETE FROM user_identities WHERE user_id = $1`, uid)
	h.join(uid, org, "owner")
}

func (o *companyOwner) enroll() enrolled {
	o.h.t.Helper()
	secret := o.authenticator()
	code := current(o.h.t, secret)
	out := o.expect("enable", http.MethodPost, "/api/v1/users/me/2fa/enable",
		`{"code":"`+code+`"}`, http.StatusOK, "")
	list, _ := out["recovery_codes"].([]any)
	e := enrolled{secret: secret, used: code}
	for _, c := range list {
		s, _ := c.(string)
		e.recovery = append(e.recovery, s)
	}
	if len(e.recovery) == 0 {
		o.h.t.Fatalf("no recovery codes: %v", out)
	}
	return e
}

func (h turnOnRoutes) number(q string, args ...any) int {
	h.t.Helper()
	var n int
	if err := h.db.QueryRowContext(context.Background(), q, args...).Scan(&n); err != nil {
		h.t.Fatalf("%s: %v", q, err)
	}
	return n
}

// locked reports a pause of the signed-in person's own checks.
func (h turnOnRoutes) locked(userID string) bool {
	h.t.Helper()
	return h.number(`SELECT count(*) FROM sign_in_doors WHERE user_id = $1 AND kind = 'signed_in' AND locked_until > NOW()`, userID) == 1
}

// lockOut sends the wrong proof until the account is locked.
func (o *companyOwner) lockOut(path, body string) {
	o.h.t.Helper()
	for tries := 0; !o.h.locked(o.id); tries++ {
		if tries == 5 {
			o.h.t.Fatal("five wrong proofs did not lock the account")
		}
		status, out := o.send(http.MethodPost, path, body)
		if status != http.StatusForbidden {
			o.h.t.Fatalf("a wrong proof: status %d: %v", status, out)
		}
	}
}

// refusedCodes sends what is not a fresh authenticator code.
func (o *companyOwner) refusedCodes(path string, body func(code string) string, e enrolled) {
	o.h.t.Helper()
	o.expect("a recovery code", http.MethodPost, path, body(e.recovery[0]), http.StatusForbidden, "STEP_UP_FAILED")
	if n := o.h.number(`SELECT count(*) FROM user_mfa_recovery_codes WHERE user_id = $1 AND used_at IS NULL`, o.id); n != len(e.recovery) {
		o.h.t.Fatalf("%d of %d recovery codes unused", n, len(e.recovery))
	}
	o.expect("a code already used", http.MethodPost, path, body(e.used), http.StatusForbidden, "STEP_UP_CODE_USED")
}

func (o *companyOwner) failuresAudited() {
	o.h.t.Helper()
	if o.h.number(`SELECT count(*) FROM audit_logs WHERE actor_id = $1 AND action = 'auth.step_up_failed'`, o.id) == 0 {
		o.h.t.Error("no failed proof in the audit log")
	}
}

func TestTurnOn_RealCodesAndLockout(t *testing.T) {
	h := newTurnOnRoutes(t)
	o, _ := h.soleOwner("entra_id")
	draft := o.prepared(o.id, o.email)
	seen := o.review(draft)
	e := o.enroll()
	path := ssoBase + "/drafts/" + draft + "/turn-on"
	body := func(code string) string { return `{"revision":1,"seen":"` + seen + `","totp":"` + code + `"}` }

	o.refusedCodes(path, body, e)
	o.lockOut(path, body(wrong(current(t, e.secret))))
	o.expect("the right code once locked", http.MethodPost, path, body(e.next(t)), http.StatusForbidden, "ACCOUNT_LOCKED")
	o.expect("a password", http.MethodPost, path,
		`{"revision":1,"seen":"`+seen+`","password":"x"}`, http.StatusBadRequest, "")
	o.failuresAudited()
	if h.count(o.org) != 1 || h.number(`SELECT count(*) FROM tenant_identity_providers WHERE tenant_id = $1`, o.org) != 1 {
		t.Fatal("a refused call changed something")
	}
}

func TestDisconnect_RealCodesAndLockout(t *testing.T) {
	h := newTurnOnRoutes(t)
	o, _ := h.soleOwner("entra_id")
	h.passwordOwner(o.org)
	other := h.connection(o.org, "okta")
	e := o.enroll()
	path := ssoBase + "/connections/" + other + "/disconnect"
	body := func(code string) string { return `{"totp":"` + code + `"}` }

	o.refusedCodes(path, body, e)
	o.expect("a password of an account with an authenticator", http.MethodPost, path,
		`{"password":"Correct-Horse-9-battery"}`, http.StatusBadRequest, "BAD_REQUEST")
	o.lockOut(path, body(wrong(current(t, e.secret))))
	o.expect("the right code once locked", http.MethodPost, path, body(e.next(t)), http.StatusForbidden, "ACCOUNT_LOCKED")
	o.failuresAudited()
	if h.number(`SELECT count(*) FROM tenant_identity_providers WHERE tenant_id = $1`, o.org) != 2 {
		t.Fatal("a refused call disconnected")
	}
}

func TestDisconnect_RealPasswordAndLockout(t *testing.T) {
	const right = "Correct-Horse-9-battery"
	h := newTurnOnRoutes(t)
	hash, err := password.New().Hash(right)
	if err != nil {
		t.Fatal(err)
	}
	org := h.organization(0)
	conn := h.connection(org, "entra_id")
	other := h.connection(org, "okta")
	owner := func() *companyOwner {
		uid, email := h.account()
		h.exec(`UPDATE users SET auth_provider = 'local', password_hash = $2 WHERE id = $1`, uid, hash)
		h.exec(`DELETE FROM user_identities WHERE user_id = $1`, uid)
		h.join(uid, org, "owner")
		return h.signedIn(uid, email, org, org, conn, time.Minute)
	}
	o, second := owner(), owner()
	path := ssoBase + "/connections/" + other + "/disconnect"

	o.lockOut(path, `{"password":"not the password"}`)
	o.expect("the right password once locked", http.MethodPost, path,
		`{"password":"`+right+`"}`, http.StatusForbidden, "ACCOUNT_LOCKED")
	o.failuresAudited()
	if h.number(`SELECT count(*) FROM tenant_identity_providers WHERE tenant_id = $1`, org) != 2 {
		t.Fatal("a refused call disconnected")
	}
	// The same call of an account that is not locked goes through.
	second.expect("the password", http.MethodPost, path, `{"password":"`+right+`"}`, http.StatusOK, "")
}

// An administrator with an authenticator of their own gets nowhere with a
// right code, and the code stays unused.
func TestOwnerSetup_AdministratorsCodeStaysUnused(t *testing.T) {
	h := newTurnOnRoutes(t)
	o, conn := h.soleOwner("entra_id")
	other := h.connection(o.org, "okta")
	owner, _ := h.account()
	h.join(owner, o.org, "owner")
	draft := o.prepared(o.id, o.email)
	seen := o.review(draft)
	e := o.enroll()
	h.exec(`UPDATE tenant_members SET role = 'admin' WHERE tenant_id = $1 AND user_id = $2`, o.org, o.id)
	admin := h.signedInAs("admin", o.id, o.email, o.org, o.org, conn, time.Minute)

	step := func() int { return h.number(`SELECT last_used_step FROM user_mfa WHERE user_id = $1`, o.id) }
	before, code := step(), e.next(t)
	admin.expect("turn on", http.MethodPost, ssoBase+"/drafts/"+draft+"/turn-on",
		`{"revision":1,"seen":"`+seen+`","totp":"`+code+`"}`, http.StatusForbidden, "")
	admin.expect("disconnect", http.MethodPost, ssoBase+"/connections/"+other+"/disconnect",
		`{"totp":"`+code+`"}`, http.StatusForbidden, "")
	admin.expect("review", http.MethodGet, ssoBase+"/drafts/"+draft+"/review", "", http.StatusForbidden, "")
	admin.expect("send back", http.MethodPost, ssoBase+"/drafts/"+draft+"/reject", "", http.StatusForbidden, "")
	if step() != before {
		t.Error("the administrator's code was used")
	}
	if h.count(o.org) != 1 || h.number(`SELECT count(*) FROM tenant_identity_providers WHERE tenant_id = $1`, o.org) != 2 {
		t.Fatal("a refused call changed something")
	}
}

// A call another site makes the browser send carries the session cookie and
// nothing else.
func TestOwnerSetup_ForgedRequest(t *testing.T) {
	h := newTurnOnRoutes(t)
	o, _ := h.soleOwner("entra_id")
	h.passwordOwner(o.org)
	other := h.connection(o.org, "okta")
	draft := o.prepared(o.id, o.email)
	seen := o.review(draft)
	e := o.enroll()

	send := func(path, body string, withToken bool) (int, string) {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, h.srv.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: middleware.DefaultAccessTokenCookieName, Value: o.token})
		if withToken {
			req.AddCookie(&http.Cookie{Name: middleware.CSRFTokenCookieName, Value: "token-of-this-page"})
			req.Header.Set(middleware.CSRFHeaderName, "token-of-this-page")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(raw)
	}
	turnOn, disconnect := ssoBase+"/drafts/"+draft+"/turn-on", ssoBase+"/connections/"+other+"/disconnect"
	code := e.next(t)
	for path, body := range map[string]string{
		turnOn:     `{"revision":1,"seen":"` + seen + `","totp":"` + code + `"}`,
		disconnect: `{"totp":"` + code + `"}`,
	} {
		if status, out := send(path, body, false); status != http.StatusForbidden || !strings.Contains(out, "CSRF") {
			t.Errorf("forged %s: status %d: %s", path, status, out)
		}
	}
	if h.count(o.org) != 1 || h.number(`SELECT count(*) FROM tenant_identity_providers WHERE tenant_id = $1`, o.org) != 2 {
		t.Fatal("a forged call changed something")
	}
	// The same call from the console's own page is read.
	if status, out := send(turnOn, `{"revision":1,"seen":"other","totp":"`+code+`"}`, true); status != http.StatusConflict {
		t.Errorf("from the console: status %d: %s", status, out)
	}
}

// longOrHidden reports an answer that carries a direction character or a very
// long name.
func longOrHidden(t *testing.T, what string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(string(raw), '\u202e') || strings.Contains(string(raw), strings.Repeat("x", 121)) {
		t.Errorf("%s carries a name as it was typed: %s", what, raw)
	}
}

func TestOwnerSetup_NamesAreCleanedInAnswersAndAudit(t *testing.T) {
	// The columns take 255 characters.
	dirty := "<b>Name</b>\u202egnp.exe " + strings.Repeat("x", 200)
	h := newTurnOnRoutes(t)
	o, _ := h.soleOwner("entra_id")
	h.passwordOwner(o.org)
	h.exec(`UPDATE users SET name = $2 WHERE id = $1`, o.id, dirty)
	other := h.connection(o.org, "okta")
	h.exec(`UPDATE tenant_identity_providers SET display_name = $2 WHERE id = $1`, other, dirty)
	draft := o.prepared(o.id, o.email)
	o.passed(draft, o.id, dirty)

	longOrHidden(t, "the settings", o.expect("settings", http.MethodGet, ssoBase, "", http.StatusOK, ""))
	longOrHidden(t, "the review", o.expect("review", http.MethodGet, ssoBase+"/drafts/"+draft+"/review", "", http.StatusOK, ""))
	longOrHidden(t, "the removal", o.expect("removal", http.MethodGet, ssoBase+"/connections/"+other+"/removal", "", http.StatusOK, ""))

	e := o.enroll()
	longOrHidden(t, "the disconnect", o.expect("disconnect", http.MethodPost, ssoBase+"/connections/"+other+"/disconnect",
		`{"totp":"`+e.next(t)+`"}`, http.StatusOK, ""))
	var name string
	if err := h.db.QueryRowContext(context.Background(),
		`SELECT resource_name FROM audit_logs WHERE tenant_id = $1 AND resource_id = $2`, o.org, other).Scan(&name); err != nil {
		t.Fatal(err)
	}
	longOrHidden(t, "the audit entry", name)
}
