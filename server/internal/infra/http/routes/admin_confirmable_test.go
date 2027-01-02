package routes

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The unlock that also confirms one action (docs/specs/console-one-code.md),
// through the real route table, step-up middleware, handler and service.

// confirmStore is one console session with the repository's mark rules; the
// SQL of those rules has its own database test.
type confirmStore struct {
	admin.ConsoleRepository
	sess  admin.Session
	fresh *admin.StepUpConfirmation
	// broken makes spending a confirmation fail.
	broken bool
}

func (s *confirmStore) MarkSessionStepUp(_ context.Context, _ shared.ID, at time.Time) error {
	s.sess.StepUpAt = &at
	if s.fresh != nil && s.fresh.Target != "" {
		s.fresh = nil
	}
	return nil
}

func (s *confirmStore) ConsumeSessionFreshStepUp(_ context.Context, _ shared.ID, action, target string, notBefore time.Time) (bool, bool, error) {
	if s.broken {
		return false, false, errors.New("session store unavailable")
	}
	m := s.fresh
	if m == nil || m.At.Before(notBefore) {
		return false, false, nil
	}
	// A key mark for an unlock is stored under the action itself; the mark an
	// unlock gives is stored under admin.UnlockMarkAction.
	storedAction, stored := m.Action, m.Target
	if m.NonceHash != "" {
		storedAction, stored = admin.UnlockMarkAction(m.Action), admin.BoundStepUpTarget(m.Target, m.NonceHash)
	}
	if !admin.FreshMarkPays(action, storedAction, stored, target) {
		return false, false, nil
	}
	s.fresh = nil
	return true, storedAction == admin.UnlockMarkAction(action), nil
}

func (s *confirmStore) SetSessionElevation(_ context.Context, _ shared.ID, role admin.AdminRole, until *time.Time, _ string, c *admin.StepUpConfirmation) error {
	s.sess.ElevatedRole, s.sess.ElevatedUntil = role, until
	s.fresh = c
	return nil
}

type confirmAudit struct {
	admin.AuditLogRepository
	entries []*admin.AuditLog
	fail    bool
}

func (a *confirmAudit) Create(_ context.Context, e *admin.AuditLog) error {
	if a.fail {
		return errors.New("audit log unavailable")
	}
	a.entries = append(a.entries, e)
	return nil
}

type confirmSessions struct {
	inventorySessions
	store *confirmStore
}

func (c confirmSessions) AuthenticateSession(context.Context, string) (*admin.AdminUser, *admin.Session, error) {
	sess := c.store.sess
	return c.a, &sess, nil
}

type confirmHarness struct {
	t      *testing.T
	store  *confirmStore
	audit  *confirmAudit
	router infrahttp.Router
	// nonce is what the requests send as the dialog's random value.
	nonce string
}

const confirmNonce = "9f2c4b7a1d8e3f605142a3b4c5d6e7f89f2c4b7a1d8e3f605142a3b4c5d6e7f8"

// accepted is what a protected route answers here when its confirmation was
// taken: the confirmer stops the request before the handler.
const accepted = http.StatusInternalServerError

func newConfirmHarness(t *testing.T) *confirmHarness {
	t.Helper()
	h := &confirmHarness{t: t, store: &confirmStore{}, audit: &confirmAudit{}, nonce: confirmNonce}
	svc := adminconsole.NewService(nil, h.store, h.audit, nil, nil, logger.NewNop())
	h.router, _, _ = inventoryRouterFull(t, func(hs *Handlers) {
		now := time.Now()
		a := admin.Reconstitute(shared.NewID(), "root@example.com", "Root", admin.AdminRoleSuperAdmin, true,
			nil, nil, "", 0, nil, nil, "", now, nil, now)
		h.store.sess = admin.Session{ID: shared.NewID(), AdminID: a.ID(), MFAVerified: true,
			AuthMethod: admin.AuthMethodPassword, CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastSeenAt: now}
		hs.AdminAuthMiddleware = middleware.NewAdminAuthMiddleware(
			confirmSessions{inventorySessions{a}, h.store}, logger.NewNop())
		hs.AdminConsole = handler.NewAdminConsoleHandler(svc, false, logger.NewNop())
		hs.AdminStepUp = middleware.AdminStepUpFunc(func(ctx context.Context, a *admin.AdminUser, sess *admin.Session, code, purpose string, _ middleware.AdminStepUpClient) error {
			err := svc.ConfirmProtected(ctx, a, sess, code, purpose, adminconsole.ClientInfo{})
			if err == nil && purpose != "console.elevate" {
				return errors.New("accepted")
			}
			return err
		})
	})
	return h
}

func (h *confirmHarness) send(method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
	req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: "s"})
	req.AddCookie(&http.Cookie{Name: middleware.AdminCSRFCookie, Value: "c"})
	req.Header.Set(middleware.CSRFHeaderName, middleware.AdminCSRFToken("s"))
	if h.nonce != "" {
		req.Header.Set(middleware.AdminConfirmHeader, h.nonce)
	}
	rec := httptest.NewRecorder()
	h.router.Handler().ServeHTTP(rec, req)
	return rec
}

// elevate unlocks with a security-key answer given just now; extra is added to
// the request body.
func (h *confirmHarness) elevate(role, extra string) *httptest.ResponseRecorder {
	// The key was asked about the same confirmation the elevation names.
	var asked struct {
		Confirm *confirmRequest `json:"confirm"`
	}
	var confirmation *admin.StepUpConfirmation
	if json.Unmarshal([]byte("{"+strings.TrimPrefix(extra, ",")+"}"), &asked) == nil && asked.Confirm != nil {
		if _, target, refusal := asked.Confirm.allowed(); refusal == "" {
			confirmation = &admin.StepUpConfirmation{Action: asked.Confirm.Action, Target: target, NonceHash: hashNonce(asked.Confirm.Nonce)}
		}
	}
	h.store.fresh = &admin.StepUpConfirmation{Action: admin.ElevateAction, Target: admin.UnlockProofTarget(confirmation), At: time.Now()}
	return h.send(http.MethodPost, "/api/v1/admin/auth/elevate",
		`{"role":"`+role+`","minutes":30,"reason":"Support case 4411 follow-up"`+extra+`}`)
}

func confirmExtra(action, target string) string {
	return `,"confirm":{"action":"` + action + `","target":"` + target + `","nonce":"` + confirmNonce + `"}`
}

var confirmCases = []struct{ action, method, path string }{
	{"organization.suspend", "POST", "/api/v1/admin/tenants/{id}/suspend"},
	{"organization.unsuspend", "POST", "/api/v1/admin/tenants/{id}/unsuspend"},
	{"organization.owner_create", "POST", "/api/v1/admin/tenants/{id}/users"},
	{"organization.owner_setup_link", "POST", "/api/v1/admin/platform-users/{id}/setup-link"},
	{"platform_user.reset_link", "POST", "/api/v1/admin/platform-users/{id}/reset-link"},
	{"platform_user.mark_verified", "POST", "/api/v1/admin/platform-users/{id}/mark-verified"},
	{"settings.email", "PUT", "/api/v1/admin/settings/email/"},
}

// neverConfirmable is every other action that asks each time: the unlock never
// stands for its own code.
var neverConfirmable = []string{
	"console.elevate", "webauthn.register", "recovery_codes.generate",
	"settings.signup", "settings.email_relay", "settings.console_mfa",
	"platform_idp.update", "platform_idp.delete", "platform_user.mfa_reset",
	"platform_user.setup_code",
	"organization.owner_email_change", "organization.purge", "approval.approve",
	"settings.captcha", "settings.region", "settings.auth_mfa", "settings.organization_setup",
	"settings.scope_blocked_names", "settings.scope_name_exception",
	"settings.leaked_secret_storage", "leaked_accounts.encrypt_fields",
	"settings.private_destinations", "settings.second_approval", "settings.outbound_connections",
	"settings.vulnfeed_sources", "settings.feed_freshness", "settings.alerts",
	"settings.ai", "settings.ai_internal", "settings.ai_org_policy", "settings.social_login",
	"settings.tenable_connector",
	"organization.sso_lock", "organization.sso_unlock", "organization.sso_turn_off",
	// Who is an administrator, what they hold or how they sign in.
	"admin.provision", "admin.promote", "admin.update", "admin.delete",
	"admin.reset_credentials", "admin.break_glass_test", "admin.idp_unbind",
	"platform_role.assign", "platform_role.revoke", "webauthn.remove",
}

func confirmTarget(action, id string) (target string) {
	if action == "settings.email" {
		return "settings"
	}
	return id
}

func TestElevate_ConfirmGrantsOnlyThatActionAndTarget(t *testing.T) {
	for _, c := range confirmCases {
		t.Run(c.action, func(t *testing.T) {
			h := newConfirmHarness(t)
			id, other := shared.NewID().String(), shared.NewID().String()
			path := strings.ReplaceAll(c.path, "{id}", id)
			grant := func() {
				if rec := h.elevate("super_admin", confirmExtra(c.action, confirmTarget(c.action, id))); rec.Code != http.StatusOK {
					t.Fatalf("elevate: %d %s", rec.Code, rec.Body)
				}
			}
			expect := func(what, method, path string, want int) {
				if rec := h.send(method, path, `{}`); rec.Code != want {
					t.Errorf("%s: %d, want %d", what, rec.Code, want)
				}
			}

			grant()
			for _, o := range confirmCases {
				if o.action != c.action {
					expect("another action "+o.action, o.method, strings.ReplaceAll(o.path, "{id}", id), http.StatusUnauthorized)
				}
			}
			if strings.Contains(c.path, "{id}") {
				expect("another target", c.method, strings.ReplaceAll(c.path, "{id}", other), http.StatusUnauthorized)
			}
			h.nonce = ""
			expect("without the dialog's value", c.method, path, http.StatusUnauthorized)
			h.nonce = strings.Repeat("0", 64)
			expect("another dialog's value", c.method, path, http.StatusUnauthorized)
			h.nonce = confirmNonce
			expect("the confirmed action", c.method, path, accepted)
			expect("a second use", c.method, path, http.StatusUnauthorized)

			grant()
			if h.store.fresh == nil {
				t.Fatal("no confirmation stored")
			}
			h.store.fresh.At = h.store.fresh.At.Add(-admin.FreshStepUpWindow - time.Second)
			expect("after its minute", c.method, path, http.StatusUnauthorized)
		})
	}
}

func TestElevate_ConfirmRefusesExcludedActions(t *testing.T) {
	id := shared.NewID().String()
	bad := map[string]string{
		"unknown":             confirmExtra("organization.delete_everything", id),
		"empty":               `,"confirm":{}`,
		"no target":           confirmExtra("organization.suspend", ""),
		"target not an id":    confirmExtra("organization.suspend", "every"),
		"settings with an id": confirmExtra("settings.email", id),
		"no random value":     `,"confirm":{"action":"organization.suspend","target":"` + id + `"}`,
		"short random value":  `,"confirm":{"action":"organization.suspend","target":"` + id + `","nonce":"abc123"}`,
	}
	for _, a := range neverConfirmable {
		bad[a] = confirmExtra(a, id)
		bad[a+" on settings"] = confirmExtra(a, "settings")
	}
	for name, extra := range bad {
		h := newConfirmHarness(t)
		rec := h.elevate("super_admin", extra)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, rec.Code)
		}
		if h.store.sess.ElevatedRole != "" || len(h.audit.entries) != 0 || h.store.sess.StepUpAt != nil {
			t.Errorf("%s: something was granted", name)
		}
		if h.store.fresh == nil || h.store.fresh.Action != "console.elevate" {
			t.Errorf("%s: the unlock proof was spent or replaced: %+v", name, h.store.fresh)
		}
	}
}

func TestElevate_ConfirmNeedsPermissionOfTargetRole(t *testing.T) {
	id := shared.NewID().String()
	for _, c := range []struct{ role, action string }{
		{"support", "platform_user.reset_link"},
		{"support", "organization.suspend"},
		{"ops_admin", "settings.email"},
	} {
		h := newConfirmHarness(t)
		if rec := h.elevate(c.role, confirmExtra(c.action, confirmTarget(c.action, id))); rec.Code != http.StatusBadRequest {
			t.Errorf("%s as %s: %d, want 400", c.action, c.role, rec.Code)
		}
		if h.store.sess.ElevatedRole != "" {
			t.Errorf("%s as %s: elevated", c.action, c.role)
		}
	}
}

func TestElevate_ConfirmAuditUnavailableGrantsNothing(t *testing.T) {
	h := newConfirmHarness(t)
	h.audit.fail = true
	rec := h.elevate("super_admin", confirmExtra("organization.suspend", shared.NewID().String()))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("elevate: %d, want 503", rec.Code)
	}
	if h.store.sess.ElevatedRole != "" || (h.store.fresh != nil && h.store.fresh.Action == "organization.suspend") {
		t.Fatalf("granted without its audit row: %+v %+v", h.store.sess, h.store.fresh)
	}
}

// When the store cannot say whether a confirmation pays, nothing runs.
func TestElevate_ConfirmStoreFailureRefuses(t *testing.T) {
	h := newConfirmHarness(t)
	id := shared.NewID().String()
	if rec := h.elevate("super_admin", confirmExtra("organization.suspend", id)); rec.Code != http.StatusOK {
		t.Fatalf("elevate: %d %s", rec.Code, rec.Body)
	}
	h.store.broken = true
	rec := h.send(http.MethodPost, "/api/v1/admin/tenants/"+id+"/suspend", `{}`)
	// accepted is also a 500; only the refusal of the check says this.
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "could not verify") {
		t.Fatalf("act with a broken store: %d %s", rec.Code, rec.Body)
	}
}

// Every action that asks each time is either on the allowlist or on the list
// of those that never are, and each allowlisted one names the route, the
// permission and the target the route table has.
func TestConfirmableActions_InventoryMatchesRouteTable(t *testing.T) {
	type seen struct{ route, target string }
	fresh := map[string]seen{}
	var current, id string
	router, _ := inventoryRouterWith(t, func(hs *Handlers) {
		hs.AdminStepUp = middleware.AdminStepUpFunc(func(ctx context.Context, _ *admin.AdminUser, _ *admin.Session, _, purpose string, _ middleware.AdminStepUpClient) error {
			if admin.FreshStepUpRequired(ctx) {
				fresh[purpose] = seen{current, admin.StepUpTarget(ctx)}
			}
			return admin.ErrStepUpRequired
		})
	})
	id = shared.NewID().String()
	params := regexp.MustCompile(`\{[a-z_A-Z]+\}`)
	h := &confirmHarness{t: t, router: router}
	for _, route := range adminWrites(t, router) {
		method, pattern, _ := strings.Cut(route, " ")
		current = route
		func() {
			// A zero-value handler behind a route without step-up may panic.
			defer func() { _ = recover() }()
			h.send(method, params.ReplaceAllString(pattern, id), `{}`)
		}()
	}

	never := map[string]bool{}
	for _, a := range neverConfirmable {
		never[a] = true
	}
	for purpose := range fresh {
		if _, ok := confirmableActions[purpose]; ok == never[purpose] {
			t.Errorf("%s: list it in exactly one of confirmableActions and neverConfirmable", purpose)
		}
	}
	if len(confirmableActions) != len(confirmCases) {
		t.Errorf("allowlist has %d actions, the spec %d", len(confirmableActions), len(confirmCases))
	}
	for _, c := range confirmCases {
		declared, ok := confirmableActions[c.action]
		if !ok {
			t.Errorf("%s: not on the allowlist", c.action)
			continue
		}
		got := fresh[c.action]
		if got.route != declared.route || got.target != confirmTarget(c.action, id) {
			t.Errorf("%s: route %q target %q, declared %q", c.action, got.route, got.target, declared.route)
		}
		if _, ok := adminRoutePermissions[declared.route]; !ok {
			t.Errorf("%s: %q has no permission", c.action, declared.route)
		}
	}
}
