package routes

// The unlock that also confirms one action (docs/specs/console-one-code.md),
// over the real route table, service and repository against a migrated
// database, with a typed code and with a (virtual) security key.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	"github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	unlockOrigin = "https://admin.ctem.example.com"
	// The value one confirmation dialog holds, and another one's.
	dialogNonce = "1f0e8a4c2b6d9e3f5a7c1b0d8e6f4a2c9b7d5e3f1a0c8b6d4e2f0a9c7b5d3e1f"
	otherNonce  = "a3c5e7f90b1d2f4a6c8e0b2d4f6a8c0e1a3c5e7f9b1d3f5a7c9e0b2d4f6a8c0e"
	unlockWhy   = "Support case 4411 follow-up"
	ownerAction = "organization.owner_create"
	linkAction  = "organization.owner_setup_link"
)

func newUnlockHarness(t *testing.T) *chainHarness {
	t.Helper()
	return newChainHarness(t, func(h *Handlers, db *postgres.DB, console *adminconsole.Service) {
		rp, err := adminconsole.NewConsoleWebAuthn(adminconsole.WebAuthnConfig{PublicURL: unlockOrigin + "/"})
		if err != nil {
			t.Fatal(err)
		}
		console.EnableWebAuthn(rp, postgres.NewAdminFactorRepository(db), postgres.NewPlatformSettingRepository(db))
		log := logger.NewNop()
		// The audit middleware, as the server wires it: it records request bodies.
		h.AdminAuditMiddleware = middleware.NewAuditMiddleware(postgres.NewAuditLogRepository(db), log)
		h.AdminOrganization.WithUserProvisioning(tenant.NewUserProvisioningService(
			postgres.NewTenantRepository(db), postgres.NewUserRepository(db), nil, nil, nil, log))
	})
}

func (h *chainHarness) unlockAdmin() *consoleAdmin {
	h.t.Helper()
	c := h.newAdmin(admin.AdminRoleSuperAdmin)
	c.verify()
	return c
}

// anotherSession signs the same administrator in a second time.
func (c *consoleAdmin) anotherSession() *consoleAdmin {
	c.h.t.Helper()
	jar, _ := cookiejar.New(nil)
	n := *c
	n.jar, n.client = jar, &http.Client{Jar: jar}
	if st, body := n.do(http.MethodPost, "/api/v1/admin/auth/login",
		map[string]string{"email": c.a.Email(), "password": chainPassword}, true); st != http.StatusOK {
		c.h.t.Fatalf("second session: %d %s", st, body)
	}
	n.resetReplayGuard()
	n.verify()
	return &n
}

// send is a console write with extra headers.
func (c *consoleAdmin) send(method, path, body string, header map[string]string) (int, string) {
	c.h.t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), method, c.h.srv.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	u, _ := url.Parse(c.h.srv.URL + "/api/v1/admin/")
	for _, ck := range c.jar.Cookies(u) {
		if ck.Name == middleware.AdminSessionCookie {
			req.Header.Set(middleware.CSRFHeaderName, middleware.AdminCSRFToken(ck.Value))
		}
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		c.h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (c *consoleAdmin) typedCode() map[string]string {
	c.resetReplayGuard()
	return map[string]string{middleware.AdminStepUpHeader: c.freshCode(false)}
}

func unlockBody(confirm map[string]string) string {
	body := map[string]any{"role": "super_admin", "minutes": 30, "reason": unlockWhy}
	if confirm != nil {
		body["confirm"] = confirm
	}
	b, _ := json.Marshal(body)
	return string(b)
}

func unlockConfirm(action, target, nonce string) map[string]string {
	return map[string]string{"action": action, "target": target, "nonce": nonce}
}

// unlock elevates with a typed code.
func (c *consoleAdmin) unlock(confirm map[string]string) {
	c.h.t.Helper()
	if st, body := c.send(http.MethodPost, "/api/v1/admin/auth/elevate", unlockBody(confirm), c.typedCode()); st != http.StatusOK {
		c.h.t.Fatalf("unlock: %d %s", st, body)
	}
}

// act sends a confirmable action without a code; nonce is the dialog's.
func (c *consoleAdmin) act(path, body, nonce string) (int, string) {
	c.h.t.Helper()
	header := map[string]string{}
	if nonce != "" {
		header["X-Admin-Confirm"] = nonce
	}
	return c.send(http.MethodPost, path, body, header)
}

// ownerPath is the first-owner route of an organization. An empty body is
// refused by the handler (400), after the step-up check accepted the request.
func ownerPath(org string) string { return "/api/v1/admin/tenants/" + org + "/users" }

func (h *chainHarness) emptyOrganization() string {
	h.t.Helper()
	id := uuid.NewString()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'Unlock IT', $2)`,
		id, "unlock-"+strings.ReplaceAll(id, "-", "")[:20])
	h.t.Cleanup(func() { _, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, id) })
	return id
}

func expectHTTP(t *testing.T, what string, got int, body string, want int) {
	t.Helper()
	if got != want {
		t.Errorf("%s: %d, want %d (%s)", what, got, want, body)
	}
}

// ---- security key -----------------------------------------------------------

type unlockKey struct {
	t       *testing.T
	priv    *ecdsa.PrivateKey
	id      []byte
	user    string // user handle, from the creation options
	counter uint32
}

var rawURL = base64.RawURLEncoding

func (k *unlockKey) authData(attested bool) []byte {
	rp := sha256.Sum256([]byte("admin.ctem.example.com"))
	flags := byte(0x05) // user present and verified
	if attested {
		flags |= 0x40
	}
	b := append([]byte{}, rp[:]...)
	b = append(b, flags)
	b = binary.BigEndian.AppendUint32(b, k.counter)
	if !attested {
		return b
	}
	b = append(b, make([]byte, 16)...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(k.id)))
	b = append(b, k.id...)
	pub, err := k.priv.PublicKey.Bytes()
	if err != nil {
		k.t.Fatal(err)
	}
	cose, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub[1:33], -3: pub[33:65]})
	return append(b, cose...)
}

func (k *unlockKey) clientData(typ, options string) []byte {
	var v struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
			User      struct {
				ID string `json:"id"`
			} `json:"user"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal([]byte(options), &v); err != nil || v.PublicKey.Challenge == "" {
		k.t.Fatalf("no challenge in %s", options)
	}
	if v.PublicKey.User.ID != "" {
		k.user = v.PublicKey.User.ID
	}
	cd, _ := json.Marshal(map[string]any{"type": typ, "challenge": v.PublicKey.Challenge, "origin": unlockOrigin, "crossOrigin": false})
	return cd
}

func (k *unlockKey) credential(response map[string]any) map[string]any {
	id := rawURL.EncodeToString(k.id)
	return map[string]any{"id": id, "rawId": id, "type": "public-key", "response": response, "clientExtensionResults": map[string]any{}}
}

// addKey registers a security key through the routes.
func (c *consoleAdmin) addKey() *unlockKey {
	t := c.h.t
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k := &unlockKey{t: t, priv: priv, id: make([]byte, 32)}
	_, _ = rand.Read(k.id)
	st, opts := c.send(http.MethodPost, "/api/v1/admin/auth/webauthn/credentials/options", "", c.typedCode())
	if st != http.StatusOK {
		t.Fatalf("registration options: %d %s", st, opts)
	}
	cd := k.clientData("webauthn.create", opts)
	att, _ := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": k.authData(true)})
	body, _ := json.Marshal(map[string]any{"name": "key", "credential": k.credential(map[string]any{
		"clientDataJSON": rawURL.EncodeToString(cd), "attestationObject": rawURL.EncodeToString(att), "transports": []string{"usb"},
	})})
	if st, res := c.send(http.MethodPost, "/api/v1/admin/auth/webauthn/credentials", string(body), nil); st >= 300 {
		t.Fatalf("register key: %d %s", st, res)
	}
	return k
}

// touch answers the key confirmation of an unlock; with an action it sends
// what the dialog sends (the hash of its value, never the value).
func (c *consoleAdmin) touch(k *unlockKey, action, target, nonce string) {
	t := c.h.t
	t.Helper()
	req := map[string]any{"action": "console.elevate"}
	if action != "" {
		sum := sha256.Sum256([]byte(nonce))
		req["confirm"] = map[string]string{"action": action, "target": target, "nonce_hash": hex.EncodeToString(sum[:])}
	}
	reqBody, _ := json.Marshal(req)
	st, opts := c.send(http.MethodPost, "/api/v1/admin/auth/step-up/webauthn/options", string(reqBody), nil)
	if st != http.StatusOK {
		t.Fatalf("step-up options: %d %s", st, opts)
	}
	cd := k.clientData("webauthn.get", opts)
	k.counter++
	ad := k.authData(false)
	sum := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), sum[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(k.credential(map[string]any{
		"clientDataJSON": rawURL.EncodeToString(cd), "authenticatorData": rawURL.EncodeToString(ad),
		"signature": rawURL.EncodeToString(sig), "userHandle": k.user,
	}))
	if st, res := c.send(http.MethodPost, "/api/v1/admin/auth/step-up/webauthn", string(body), nil); st != http.StatusNoContent {
		t.Fatalf("step-up answer: %d %s", st, res)
	}
}

// keyUnlock sends the unlock after a touch, without a code.
func (c *consoleAdmin) keyUnlock(confirm map[string]string) (int, string) {
	c.h.t.Helper()
	return c.send(http.MethodPost, "/api/v1/admin/auth/elevate", unlockBody(confirm), nil)
}

// ---- tests ------------------------------------------------------------------

// A key touch given for a plain unlock does not pay for an unlock that also
// confirms an action.
func TestUnlockConfirm_PlainKeyTouchCarriesNoAction_DB(t *testing.T) {
	h := newUnlockHarness(t)
	c := h.unlockAdmin()
	k := c.addKey()
	org := h.emptyOrganization()

	c.touch(k, "", "", "")
	st, body := c.keyUnlock(unlockConfirm(ownerAction, org, dialogNonce))
	expectHTTP(t, "unlock with a confirm after a plain touch", st, body, http.StatusUnauthorized)
	st, body = c.act(ownerPath(org), `{}`, dialogNonce)
	if st != http.StatusUnauthorized && st != http.StatusForbidden {
		t.Errorf("act: %d, want refused (%s)", st, body)
	}
}

// The touch names one action, target and dialog: the unlock must carry the
// same, and the act the dialog's value. Each case has its own console: the
// sign-in rate limit counts the key steps.
func TestUnlockConfirm_KeyTouchIsForWhatItNamed_DB(t *testing.T) {
	touched := func(t *testing.T) (*consoleAdmin, string, string) {
		h := newUnlockHarness(t)
		c := h.unlockAdmin()
		k := c.addKey()
		org, other := h.emptyOrganization(), h.emptyOrganization()
		c.touch(k, ownerAction, org, dialogNonce)
		return c, org, other
	}
	for what, confirm := range map[string]func(org, other string) map[string]string{
		"another action and target": func(_, other string) map[string]string { return unlockConfirm(linkAction, other, dialogNonce) },
		"another target":            func(_, other string) map[string]string { return unlockConfirm(ownerAction, other, dialogNonce) },
		"another dialog":            func(org, _ string) map[string]string { return unlockConfirm(ownerAction, org, otherNonce) },
		"a plain unlock":            func(_, _ string) map[string]string { return nil },
	} {
		t.Run(what, func(t *testing.T) {
			c, org, other := touched(t)
			st, body := c.keyUnlock(confirm(org, other))
			expectHTTP(t, what, st, body, http.StatusUnauthorized)
		})
	}

	t.Run("as touched", func(t *testing.T) {
		c, org, _ := touched(t)
		st, body := c.keyUnlock(unlockConfirm(ownerAction, org, dialogNonce))
		if st != http.StatusOK {
			t.Fatalf("unlock as touched: %d %s", st, body)
		}
		st, body = c.act(ownerPath(org), `{}`, "")
		expectHTTP(t, "act without the value", st, body, http.StatusUnauthorized)
		st, body = c.act(ownerPath(org), `{}`, otherNonce)
		expectHTTP(t, "act with another value", st, body, http.StatusUnauthorized)
		st, body = c.act(ownerPath(org), `{}`, dialogNonce)
		expectHTTP(t, "the act", st, body, http.StatusBadRequest)
		st, body = c.act(ownerPath(org), `{}`, dialogNonce)
		expectHTTP(t, "the act again", st, body, http.StatusUnauthorized)
	})
}

// With a typed code: the act needs the dialog's value, a request without it
// spends nothing, and an act the handler refuses has spent it.
func TestUnlockConfirm_ActNeedsTheDialogsValue_DB(t *testing.T) {
	h := newUnlockHarness(t)
	c := h.unlockAdmin()
	org := h.emptyOrganization()

	st, body := c.send(http.MethodPost, "/api/v1/admin/auth/elevate",
		unlockBody(map[string]string{"action": ownerAction, "target": org}), c.typedCode())
	expectHTTP(t, "unlock with a confirm and no value", st, body, http.StatusBadRequest)

	c.unlock(unlockConfirm(ownerAction, org, dialogNonce))
	st, body = c.act(ownerPath(org), `{}`, "")
	expectHTTP(t, "act without the value", st, body, http.StatusUnauthorized)
	st, body = c.act(ownerPath(org), `{}`, otherNonce)
	expectHTTP(t, "act with another value", st, body, http.StatusUnauthorized)
	st, body = c.act(ownerPath(org), `{}`, dialogNonce)
	expectHTTP(t, "the act, answered by the handler", st, body, http.StatusBadRequest)
	st, body = c.act(ownerPath(org), `{}`, dialogNonce)
	expectHTTP(t, "the same act again", st, body, http.StatusUnauthorized)
}

// A confirmation belongs to the session that unlocked.
func TestUnlockConfirm_OtherSessionsAndAdministratorsAreRefused_DB(t *testing.T) {
	for what, other := range map[string]func(h *chainHarness, c *consoleAdmin) *consoleAdmin{
		"another session":       func(_ *chainHarness, c *consoleAdmin) *consoleAdmin { return c.anotherSession() },
		"another administrator": func(h *chainHarness, _ *consoleAdmin) *consoleAdmin { return h.unlockAdmin() },
	} {
		t.Run(what, func(t *testing.T) {
			h := newUnlockHarness(t)
			c := h.unlockAdmin()
			who := other(h, c)
			org := h.emptyOrganization()

			c.unlock(unlockConfirm(ownerAction, org, dialogNonce))
			who.unlock(nil)
			st, body := who.act(ownerPath(org), `{}`, dialogNonce)
			expectHTTP(t, what, st, body, http.StatusUnauthorized)
			st, body = c.act(ownerPath(org), `{}`, dialogNonce)
			expectHTTP(t, "the session that unlocked", st, body, http.StatusBadRequest)
		})
	}
}

// Locking and signing out remove the confirmation.
func TestUnlockConfirm_LockAndSignOutRemoveIt_DB(t *testing.T) {
	h := newUnlockHarness(t)
	c := h.unlockAdmin()
	org := h.emptyOrganization()

	c.unlock(unlockConfirm(ownerAction, org, dialogNonce))
	if st, body := c.send(http.MethodDelete, "/api/v1/admin/auth/elevate", "", nil); st >= 300 {
		t.Fatalf("lock: %d %s", st, body)
	}
	// The row itself: the next unlock would replace a confirmation left behind.
	var left int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM admin_sessions WHERE admin_id = $1
		AND (fresh_step_up_at IS NOT NULL OR fresh_step_up_action IS NOT NULL OR fresh_step_up_target IS NOT NULL)`,
		c.a.ID().String()).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 0 {
		t.Errorf("sessions still holding a confirmation after lock: %d", left)
	}
	st, body := c.act(ownerPath(org), `{}`, dialogNonce)
	if st != http.StatusUnauthorized && st != http.StatusForbidden {
		t.Errorf("after lock: %d, want refused (%s)", st, body)
	}
	c.unlock(nil)
	st, body = c.act(ownerPath(org), `{}`, dialogNonce)
	expectHTTP(t, "after unlocking again", st, body, http.StatusUnauthorized)

	c.unlock(unlockConfirm(ownerAction, org, dialogNonce))
	if st, body := c.send(http.MethodPost, "/api/v1/admin/auth/logout", "", nil); st >= 300 {
		t.Fatalf("sign out: %d %s", st, body)
	}
	st, body = c.act(ownerPath(org), `{}`, dialogNonce)
	if st != http.StatusUnauthorized && st != http.StatusForbidden {
		t.Errorf("after sign out: %d, want refused (%s)", st, body)
	}
}

// An unlock's confirmation is for the act it named: it does not pay for an
// owner recovery through the same route.
func TestUnlockConfirm_DoesNotPayForOwnerRecovery_DB(t *testing.T) {
	h := newUnlockHarness(t)
	c := h.unlockAdmin()
	org := h.emptyOrganization()

	c.unlock(unlockConfirm(ownerAction, org, dialogNonce))
	st, body := c.act(ownerPath(org),
		`{"email":"owner@example.com","name":"Owner","recovery":true,"reason":"`+unlockWhy+`"}`, dialogNonce)
	expectHTTP(t, "owner recovery", st, body, http.StatusUnauthorized)
}

// The audit log keeps the unlock request, never the dialog's value: anyone who
// reads the log would otherwise hold what the act needs.
func TestUnlockConfirm_AuditLogNeverHoldsTheDialogsValue_DB(t *testing.T) {
	h := newUnlockHarness(t)
	c := h.unlockAdmin()
	k := c.addKey()
	org := h.emptyOrganization()
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	nonce := hex.EncodeToString(raw)

	c.unlock(unlockConfirm(ownerAction, org, nonce))
	// The key path: the console first sends the unlock without a proof.
	st, body := c.keyUnlock(unlockConfirm(ownerAction, org, nonce))
	expectHTTP(t, "unlock without a proof", st, body, http.StatusUnauthorized)
	c.touch(k, ownerAction, org, nonce)
	if st, body = c.keyUnlock(unlockConfirm(ownerAction, org, nonce)); st != http.StatusOK {
		t.Fatalf("unlock with the key: %d %s", st, body)
	}
	_, _ = c.act(ownerPath(org), `{}`, nonce)

	var unlocks, leaked int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FILTER (WHERE request_body #>> '{confirm,action}' = $2),
		count(*) FILTER (WHERE position($3 in row_to_json(l)::text) > 0)
		FROM admin_audit_logs l WHERE admin_id = $1`, c.a.ID().String(), ownerAction, nonce).Scan(&unlocks, &leaked); err != nil {
		t.Fatal(err)
	}
	if unlocks == 0 {
		t.Fatal("no unlock request in the audit log: the test proves nothing")
	}
	if leaked != 0 {
		t.Errorf("audit rows holding the dialog's value: %d", leaked)
	}
}
