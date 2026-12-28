package routes

// GET /api/v1/admin/overview over the real route registration against a
// migrated database:
//
//   - every console role (readonly included) reads it once the TOTP step is
//     done; a session that has not passed the step, and an organization
//     user's tenant token, are refused;
//   - an organization without an active owner is counted and named, and one
//     with an owner is not;
//   - the response carries counts and organization names only: no
//     administrator email and no member detail.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"

	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func newOverviewHarness(t *testing.T) *chainHarness {
	return newChainHarness(t, func(h *Handlers, db *postgres.DB, _ *adminconsole.Service) {
		h.AdminOverview = handler.NewAdminOverviewHandler(
			func(ctx context.Context, now time.Time) (postgres.AdminOverviewCounts, error) {
				return postgres.ReadAdminOverview(ctx, db.DB, now)
			},
			func(ctx context.Context) (postgres.OpsSnapshot, error) { return postgres.ReadOpsSnapshot(ctx, db.DB) },
			postgres.NewAdminRepository(db), 0, logger.NewNop()).
			WithApprovals(postgres.NewAdminApprovalRepository(db).Waiting).
			WithAIAutomationsRefused(func(ctx context.Context) (int, error) {
				return postgres.CountAIAutomationsRefused(ctx, db.DB)
			})
		h.AdminAuth = handler.NewAdminAuthHandler(logger.NewNop()).
			WithApprovals(postgres.NewAdminApprovalRepository(db).Waiting)
	})
}

func TestAdminOverviewRoute(t *testing.T) {
	h := newOverviewHarness(t)

	// An organization with no owner, and one with an owner.
	orphan := h.organization(0)
	owned := h.organization(0)
	ownerToken := h.tenantToken(owned, "owner")

	t.Run("unverified console session is refused", func(t *testing.T) {
		c := newOverviewHarness(t).newAdmin(admin.AdminRoleSuperAdmin)
		if code, body := c.do(http.MethodGet, "/api/v1/admin/overview", nil, false); code != http.StatusUnauthorized {
			t.Fatalf("want 401 before the TOTP step, got %d %s", code, body)
		}
	})

	t.Run("tenant token is refused", func(t *testing.T) {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, h.srv.URL+"/api/v1/admin/overview", nil)
		req.Header.Set("Authorization", "Bearer "+ownerToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("want 401 for a tenant token, got %d", resp.StatusCode)
		}
	})

	for _, role := range []admin.AdminRole{admin.AdminRoleReadonly, admin.AdminRoleOpsAdmin, admin.AdminRoleSuperAdmin} {
		t.Run(string(role)+" reads the overview", func(t *testing.T) {
			// A harness per admin: each console sign-in spends the
			// per-client login budget (5/min).
			c := newOverviewHarness(t).newAdmin(role)
			c.verify()
			code, body := c.do(http.MethodGet, "/api/v1/admin/overview", nil, false)
			if code != http.StatusOK {
				t.Fatalf("want 200, got %d %s", code, body)
			}
			var got handler.AdminOverviewResponse
			if err := json.Unmarshal([]byte(body), &got); err != nil {
				t.Fatal(err)
			}
			if got.Organizations.Total < 2 || got.Organizations.WithoutOwner < 1 {
				t.Fatalf("organizations not counted: %+v", got.Organizations)
			}
			if !got.Platform.SchemaKnown || got.Platform.SchemaVersion == 0 {
				t.Fatalf("schema version not read: %+v", got.Platform)
			}
			// The sample is the newest few; ours were just created, so the
			// orphan is in it unless more than five newer orphans exist.
			names := map[string]bool{}
			for _, o := range got.Organizations.WithoutOwnerSample {
				names[o.ID] = true
			}
			if got.Organizations.WithoutOwner <= 5 && !names[orphan] {
				t.Fatalf("organization without owner %s not named: %+v", orphan, got.Organizations.WithoutOwnerSample)
			}
			if names[owned] {
				t.Fatalf("organization with an owner %s listed as without owner", owned)
			}
			if strings.Contains(body, "@it.test") {
				t.Fatalf("overview leaks an email: %s", body)
			}
		})
	}
}

// The break-glass and failed-action counts move with the admin audit rows
// they count.
func TestAdminOverviewSecurityCounts(t *testing.T) {
	h := newOverviewHarness(t)
	c := h.newAdmin(admin.AdminRoleReadonly)
	c.verify()

	read := func() handler.AdminOverviewResponse {
		t.Helper()
		code, body := c.do(http.MethodGet, "/api/v1/admin/overview", nil, false)
		if code != http.StatusOK {
			t.Fatalf("overview: %d %s", code, body)
		}
		var got handler.AdminOverviewResponse
		_ = json.Unmarshal([]byte(body), &got)
		return got
	}
	before := read()

	marker := uuid.NewString()
	t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM admin_audit_logs WHERE admin_email = $1`, marker+"@it.test")
	})
	ins := func(action string, success bool, age time.Duration) {
		h.exec(`INSERT INTO admin_audit_logs (admin_email, action, success, created_at) VALUES ($1, $2, $3, $4)`,
			marker+"@it.test", action, success, time.Now().Add(-age))
	}
	ins("console.break_glass_sign_in", true, time.Hour)
	ins("console.break_glass_sign_in", true, 8*24*time.Hour) // older than 7 days
	ins("platform.signup_burst", true, time.Hour)
	ins("platform.signup_burst", true, 25*time.Hour) // older than 24 hours
	ins("console.mfa_failed", false, time.Hour)
	ins("console.mfa_failed", false, 25*time.Hour) // older than 24 hours

	after := read()
	if d := after.Security.BreakGlassSignIns7d - before.Security.BreakGlassSignIns7d; d != 1 {
		t.Fatalf("break-glass sign-ins moved by %d, want 1", d)
	}
	if d := after.Security.SignupBursts24h - before.Security.SignupBursts24h; d != 1 {
		t.Fatalf("sign-up bursts moved by %d, want 1", d)
	}
	// The recent break-glass row is a success; only the recent failure counts.
	if d := after.Security.FailedAdminActions24h - before.Security.FailedAdminActions24h; d != 1 {
		t.Fatalf("failed actions moved by %d, want 1", d)
	}
}

// Pending access requests (confirmed, not decided) are counted for the
// Requests inbox; unconfirmed and decided ones are not.
func TestAdminOverviewAccessRequests(t *testing.T) {
	h := newOverviewHarness(t)
	c := h.newAdmin(admin.AdminRoleReadonly)
	c.verify()
	read := func() handler.AdminOverviewResponse {
		t.Helper()
		code, body := c.do(http.MethodGet, "/api/v1/admin/overview", nil, false)
		if code != http.StatusOK {
			t.Fatalf("overview: %d %s", code, body)
		}
		var got handler.AdminOverviewResponse
		_ = json.Unmarshal([]byte(body), &got)
		return got
	}
	before := read()
	marker := uuid.NewString()[:8]
	t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM access_requests WHERE company LIKE $1`, "ovr-"+marker+"%")
	})
	for i, st := range []string{"pending", "unconfirmed", "approved", "rejected"} {
		h.exec(`INSERT INTO access_requests (company, email, domain, status, confirmed_at, created_at)
			VALUES ($1, $2, 'example.test', $3, now() - interval '2 hours', now() - interval '3 hours')`,
			"ovr-"+marker+"-"+st, "r"+string(rune('a'+i))+marker+"@example.test", st)
	}
	after := read()
	if d := after.Requests.AccessPending - before.Requests.AccessPending; d != 1 {
		t.Fatalf("pending access requests moved by %d, want 1", d)
	}
	if after.Requests.AccessOldestSeconds < 7000 {
		t.Fatalf("oldest pending = %ds, want about 2 hours", after.Requests.AccessOldestSeconds)
	}
}

// Waiting approval requests are counted for the owner who may decide them: not
// the ones they made, not decided or expired ones, and not for a role that can
// never approve. A read-only session of an owner is told too, so they know to
// elevate.
func TestAdminOverviewWaitingApprovals(t *testing.T) {
	read := func(c *consoleAdmin) handler.AdminOverviewRequests {
		t.Helper()
		code, body := c.do(http.MethodGet, "/api/v1/admin/overview", nil, false)
		if code != http.StatusOK {
			t.Fatalf("overview: %d %s", code, body)
		}
		var got handler.AdminOverviewResponse
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatal(err)
		}
		return got.Requests
	}
	// The console menu's number comes with the session, so it costs no request.
	inSession := func(c *consoleAdmin) int64 {
		t.Helper()
		code, body := c.do(http.MethodGet, "/api/v1/admin/auth/validate", nil, false)
		if code != http.StatusOK {
			t.Fatalf("validate: %d %s", code, body)
		}
		var got handler.ValidateResponse
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatal(err)
		}
		return got.ApprovalsWaiting
	}
	ownerH, supportH := newOverviewHarness(t), newOverviewHarness(t)
	owner, support := ownerH.newAdmin(admin.AdminRoleSuperAdmin), supportH.newAdmin(admin.AdminRoleOpsAdmin)
	owner.verify()
	support.verify()
	asker := ownerH.rosterTarget(admin.AdminRoleSuperAdmin)
	before := read(owner)

	ask := func(by *admin.AdminUser, expires, decision string) {
		ownerH.exec(`INSERT INTO admin_approvals (id, action, target, reason, requested_by, requested_at, expires_at, decision, decided_at)
			VALUES ($1, 'signup.open', $2, 'test', $3, now() - interval '2 hours', now() + $4::interval, NULLIF($5, ''),
			        CASE WHEN $5 = '' THEN NULL ELSE now() END)`,
			uuid.NewString(), "ovr-"+uuid.NewString(), by.ID().String(), expires, decision)
	}
	ask(asker, "22 hours", "")
	ask(asker, "22 hours", "canceled")
	ask(asker, "-1 hours", "")
	ask(owner.a, "22 hours", "")

	after := read(owner)
	if d := after.ApprovalsWaiting - before.ApprovalsWaiting; d != 1 {
		t.Fatalf("approvals waiting for the owner moved by %d, want 1", d)
	}
	if after.ApprovalsOldestSeconds < 7000 {
		t.Fatalf("oldest waiting approval = %ds, want about 2 hours", after.ApprovalsOldestSeconds)
	}
	if n := inSession(owner); n != after.ApprovalsWaiting {
		t.Fatalf("the session says %d wait, the overview %d", n, after.ApprovalsWaiting)
	}
	if n := inSession(support); n != 0 {
		t.Fatalf("the session of an administrator who cannot approve says %d wait, want 0", n)
	}
	if got := read(support); got.ApprovalsWaiting != 0 || got.ApprovalsOldestSeconds != 0 {
		t.Fatalf("an administrator who cannot approve sees %+v, want none", got)
	}
}

// Live automations that ask the AI for an owner who may not are counted, as a
// number only; a switched-off one and one without an AI step are not.
func TestAdminOverviewAIAutomationsRefused(t *testing.T) {
	h := newOverviewHarness(t)
	c := h.newAdmin(admin.AdminRoleReadonly)
	c.verify()
	read := func() (int, string) {
		t.Helper()
		code, body := c.do(http.MethodGet, "/api/v1/admin/overview", nil, false)
		var got handler.AdminOverviewResponse
		if err := json.Unmarshal([]byte(body), &got); code != http.StatusOK || err != nil || got.Platform.AIAutomationsOwnerRefused == nil {
			t.Fatalf("overview: %d %s", code, body)
		}
		return *got.Platform.AIAutomationsOwnerRefused, body
	}
	before, _ := read()
	org := h.organization(0)
	for _, a := range []struct {
		action string
		active bool
	}{{"trigger_ai_triage", true}, {"trigger_ai_triage", false}, {"add_tags", true}} {
		auto, version := uuid.NewString(), uuid.NewString()
		h.exec(`INSERT INTO automations (id, tenant_id, name, is_active, mode) VALUES ($1, $2, $3, $4, 'simulate')`, auto, org, "secret-name-"+auto, a.active)
		h.exec(`INSERT INTO automation_versions (id, tenant_id, automation_id, version, definition, digest, risk_class, status)
			VALUES ($1, $2, $3, 1, jsonb_build_object('nodes', jsonb_build_array(jsonb_build_object('config', jsonb_build_object('action_type', $4::text)))), 'x', 'elevated', 'published')`,
			version, org, auto, a.action)
		h.exec(`UPDATE automations SET mode = 'live', published_version_id = $1 WHERE id = $2`, version, auto)
	}
	after, body := read()
	if after-before != 1 {
		t.Fatalf("refused automations moved by %d, want 1", after-before)
	}
	if strings.Contains(body, "secret-name-") {
		t.Fatal("the overview names an automation")
	}
}
