package handler

// Owner recovery within 7 days of the platform blocking an owner
// (docs/architecture/user-onboarding.md, "Owner recovery"): only with the
// approval of a second platform owner for exactly this recovery. Exercised
// through the real handler, provisioning service, approval service and
// repositories. Whoever approves was a platform owner before the block. Needs DATABASE_URL (CI's Test job provides one).

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/adminapproval"
	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	"github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

func TestAdminOwnerRecovery_AfterBlock_DB(t *testing.T) {
	if testdb.URL() == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	// Whether a second platform owner exists is a fact of the whole database.
	raw := testdb.PrivateDatabase(t, "owner_recovery_block", "../../../../migrations")
	ctx := t.Context()
	pg := &postgres.DB{DB: raw}
	log := logger.NewNop()
	tenantRepo, userRepo, adminRepo := postgres.NewTenantRepository(pg), postgres.NewUserRepository(pg), postgres.NewAdminRepository(pg)
	dir := postgres.NewPlatformUserDirectory(pg)
	approvals := adminapproval.NewService(postgres.NewAdminApprovalRepository(pg), adminRepo, postgres.NewAuditLogRepository(pg), log)
	approvalRepo := postgres.NewAdminApprovalRepository(pg)
	approvals.SetOwnerSince(approvalRepo.PlatformOwnerSinceBefore)
	// insert is the last step of an approved recovery, on its own.
	insert := func(m *tenantdom.Membership, approval shared.ID) error {
		return tenantRepo.CreateApprovedOwnerMembership(ctx, m, func(ctx context.Context, email string, blockedAt time.Time) (bool, func(), error) {
			return approvalRepo.HoldOwnerRecovery(ctx, approval, m.TenantID(), email, blockedAt)
		})
	}

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := raw.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	platformOwner := func(name string) *admin.AdminUser {
		t.Helper()
		a, err := admin.NewAdminUser(name+"@op.example", name, admin.AdminRoleSuperAdmin, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := adminRepo.Create(ctx, a); err != nil {
			t.Fatal(err)
		}
		return a
	}
	// ownedOrg is an organization with one owner; used says that the owner set a
	// password.
	ownedOrg := func(used bool) (string, shared.ID) {
		t.Helper()
		org, uid := uuid.NewString(), uuid.NewString()
		var hash any
		if used {
			hash = "x"
		}
		exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'Recovery IT', $2)`, org, "rec-"+org[:13])
		exec(`INSERT INTO users (id, email, name, status, auth_provider, password_hash) VALUES ($1, $2, 'Owner', 'active', 'local', $3)`, uid, uid+"@it.test", hash)
		exec(`INSERT INTO tenant_members (id, user_id, tenant_id, role, status) VALUES ($1, $2, $3, 'owner', 'active')`, uuid.NewString(), uid, org)
		return org, shared.MustIDFromString(uid)
	}
	block := func(id shared.ID, blocked bool) {
		t.Helper()
		if _, err := dir.SetBlocked(ctx, id, blocked, nil, "test"); err != nil {
			t.Fatal(err)
		}
	}
	blockedAgo := func(id shared.ID, ago string) {
		t.Helper()
		exec(`UPDATE users SET blocked_at = now() - $2::interval WHERE id = $1`, id.String(), ago)
	}
	type answer struct {
		code int
		body struct {
			Code    string `json:"code"`
			Message string `json:"message"`
			Details struct {
				Action string    `json:"action"`
				Target string    `json:"target"`
				Label  string    `json:"target_label"`
				Until  time.Time `json:"until"`
			} `json:"details"`
		}
		raw     string
		created bool
	}
	recoverOwner := func(by *admin.AdminUser, org, email string, mail bool) answer {
		t.Helper()
		prov := tenant.NewUserProvisioningService(tenantRepo, userRepo, nil, firstOwnerTestMailer{deliverable: mail}, nil, log)
		prov.SetOwnerRecoveryApprovals(approvalRepo.HoldOwnerRecovery)
		h := NewAdminOrganizationHandler(postgres.NewAdminOrganizationRepository(pg), tenant.NewTenantService(tenantRepo, log), userRepo, validator.New(), log).
			WithUserProvisioning(prov).WithStepUp(recoveryStepUp{}).WithApprovals(approvals)
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/admin/tenants/"+org+"/users",
			strings.NewReader(`{"email":"`+email+`","recovery":true,"reason":"The owner account was taken over; ticket 4411","totp_code":"123456"}`))
		req.SetPathValue(middleware.AdminTenantParam, org)
		c := context.WithValue(req.Context(), middleware.AdminRoleKey, string(by.Role()))
		rec := httptest.NewRecorder()
		h.CreateUser(rec, req.WithContext(context.WithValue(c, middleware.AdminUserKey, by)))
		out := answer{code: rec.Code, raw: rec.Body.String()}
		_ = json.Unmarshal(rec.Body.Bytes(), &out.body)
		if err := raw.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE email = lower($1))`, email).Scan(&out.created); err != nil {
			t.Fatal(err)
		}
		return out
	}
	email := func() string { return "new-" + uuid.NewString()[:8] + "@it.test" }
	want := func(when string, a answer, code int, errCode string) {
		t.Helper()
		if a.code != code || a.body.Code != errCode && errCode != "" || a.created != (code == http.StatusCreated) {
			t.Errorf("%s: %d %s (account created: %v), want %d %s", when, a.code, a.raw, a.created, code, errCode)
		}
	}
	approve := func(by, as *admin.AdminUser, a answer) {
		t.Helper()
		ap, err := approvals.Request(ctx, by, admin.ApprovalAction(a.body.Details.Action), a.body.Details.Target, "The owner account was taken over", adminconsole.ClientInfo{})
		if err != nil {
			t.Fatalf("ask: %v", err)
		}
		if _, err := approvals.Approve(ctx, as, ap.ID, "", adminconsole.ClientInfo{}); err != nil {
			t.Fatalf("approve: %v", err)
		}
	}

	first := platformOwner("first")

	t.Run("one platform owner: refused for 7 days", func(t *testing.T) {
		org, owner := ownedOrg(true)
		block(owner, true)
		a := recoverOwner(first, org, email(), true)
		want("just blocked", a, http.StatusConflict, "OWNER_BLOCKED_RECENTLY")
		if d := time.Until(a.body.Details.Until); d < 7*24*time.Hour-time.Minute || d > 7*24*time.Hour+time.Minute {
			t.Errorf("until %v, want 7 days from now", a.body.Details.Until)
		}
		if !strings.Contains(a.body.Message, "unblock the owner") ||
			!strings.Contains(a.body.Message, a.body.Details.Until.Format("2 January 2006")) {
			t.Errorf("message %q must say until when and what can be done", a.body.Message)
		}
		want("email off", recoverOwner(first, org, email(), false), http.StatusBadRequest, "")
		blockedAgo(owner, "6 days 23 hours")
		want("nearly 7 days", recoverOwner(first, org, email(), true), http.StatusConflict, "OWNER_BLOCKED_RECENTLY")
		blockedAgo(owner, "8 days")
		block(owner, false)
		block(owner, true)
		want("blocked again", recoverOwner(first, org, email(), true), http.StatusConflict, "OWNER_BLOCKED_RECENTLY")
		blockedAgo(owner, "7 days 1 minute")
		want("after 7 days", recoverOwner(first, org, email(), true), http.StatusCreated, "")
		var single int
		if err := raw.QueryRowContext(ctx, `SELECT count(*) FROM admin_audit_logs WHERE action = $1`, adminapproval.ActionSingleAdmin).Scan(&single); err != nil || single != 0 {
			t.Errorf("a refused recovery was recorded as run alone: %d %v", single, err)
		}
	})

	t.Run("a block that takes nothing from the organization does not count", func(t *testing.T) {
		org, owner := ownedOrg(false)
		block(owner, true)
		want("an owner who never set a password", recoverOwner(first, org, email(), true), http.StatusCreated, "")

		org, owner = ownedOrg(true)
		exec(`UPDATE tenant_members SET status = 'suspended' WHERE tenant_id = $1`, org)
		block(owner, true)
		want("an owner the organization suspended", recoverOwner(first, org, email(), true), http.StatusCreated, "")

		_, elsewhere := ownedOrg(true)
		block(elsewhere, true)
		org, _ = ownedOrg(true)
		exec(`UPDATE tenant_members SET status = 'suspended' WHERE tenant_id = $1`, org)
		want("an owner of another organization", recoverOwner(first, org, email(), true), http.StatusCreated, "")
	})

	// Added after the block: no more than the asker's own second account, as far
	// as anybody can tell.
	t.Run("a platform owner added after the block cannot approve", func(t *testing.T) {
		org, owner := ownedOrg(true)
		addr := email()
		var blockedAt time.Time
		askAnyway := func(by *admin.AdminUser) shared.ID {
			t.Helper()
			if err := raw.QueryRowContext(ctx, `SELECT blocked_at FROM users WHERE id = $1`, owner.String()).Scan(&blockedAt); err != nil {
				t.Fatal(err)
			}
			ap, err := approvals.Request(ctx, by, admin.ApprovalOwnerRecovery, admin.OwnerRecoveryTarget(shared.MustIDFromString(org), addr, blockedAt), "The owner account was taken over", adminconsole.ClientInfo{})
			if err != nil {
				t.Fatal(err)
			}
			return ap.ID
		}
		cannotApprove := func(when string, late *admin.AdminUser) {
			t.Helper()
			want(when, recoverOwner(first, org, addr, true), http.StatusConflict, "OWNER_BLOCKED_RECENTLY")
			id := askAnyway(first)
			if _, err := approvals.Approve(ctx, late, id, "", adminconsole.ClientInfo{}); !errors.Is(err, admin.ErrApproverTooNew) {
				t.Errorf("%s: approve: %v, want ErrApproverTooNew", when, err)
			}
			// Even an approval written some other way opens nothing.
			exec(`UPDATE admin_approvals SET decision = 'approved', decided_by = $2, decided_at = now() WHERE id = $1`, id.String(), late.ID().String())
			want(when+", approved anyway", recoverOwner(first, org, addr, true), http.StatusConflict, "OWNER_BLOCKED_RECENTLY")
			exec(`UPDATE admin_approvals SET decision = 'approved', consumed_at = now() WHERE id = $1`, id.String())
			uid := uuid.NewString()
			exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'New owner')`, uid, addr)
			m, err := tenantdom.NewOwnerMembership(shared.MustIDFromString(uid), shared.MustIDFromString(org))
			if err != nil {
				t.Fatal(err)
			}
			if err := insert(m, id); !errors.Is(err, tenantdom.ErrOwnerBlockedRecently) {
				t.Errorf("%s: insert with that approval: %v, want ErrOwnerBlockedRecently", when, err)
			}
			exec(`DELETE FROM users WHERE id = $1`, uid)
		}

		block(owner, true)
		late := platformOwner("late")
		cannotApprove("added after the block", late)

		// There before the block, removed and added again after it.
		blockedAgo(owner, "0 seconds")
		if err := adminRepo.Delete(ctx, late.ID()); err != nil {
			t.Fatal(err)
		}
		late = platformOwner("late")
		cannotApprove("removed and added again", late)

		// There before the block, but not as a platform owner: each change that
		// makes one goes through the console's own handler.
		changes := func(name string, before, after string) {
			a := platformOwner(name)
			exec(`UPDATE admin_users SET `+before+` WHERE id = $1`, a.ID().String())
			blockedAgo(owner, "0 seconds")
			h := NewAdminUserHandler(adminRepo, log).WithApprovals(approvals)
			req := httptest.NewRequestWithContext(ctx, http.MethodPatch, "/api/v1/admin/admins/"+a.ID().String(), strings.NewReader(after))
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("id", a.ID().String())
			req.SetPathValue("id", a.ID().String())
			c := context.WithValue(req.Context(), chi.RouteCtxKey, rctx)
			rec := httptest.NewRecorder()
			h.Update(rec, req.WithContext(context.WithValue(c, middleware.AdminUserKey, first)))
			if rec.Code != http.StatusOK {
				t.Fatalf("%s: %d %s", name, rec.Code, rec.Body.String())
			}
			cannotApprove(name, a)
			exec(`UPDATE admin_users SET is_active = false WHERE id = $1`, a.ID().String())
		}
		exec(`UPDATE admin_users SET is_active = false WHERE id = $1`, late.ID().String())
		changes("promoted", `role = 'readonly'`, `{"role":"super_admin","reason":"Second platform owner; ticket 4412"}`)
		changes("reactivated", `is_active = false`, `{"is_active":true,"reason":"Second platform owner; ticket 4412"}`)
	})

	second := platformOwner("second")

	t.Run("a second platform owner approves exactly this recovery", func(t *testing.T) {
		org, owner := ownedOrg(true)
		block(owner, true)
		addr := email()
		asked := recoverOwner(first, org, addr, true)
		want("not approved yet", asked, http.StatusPreconditionRequired, "SECOND_APPROVAL_REQUIRED")
		if asked.body.Details.Action != string(admin.ApprovalOwnerRecovery) || !strings.Contains(asked.body.Details.Label, addr) {
			t.Fatalf("details %+v must name the action and the new address", asked.body.Details)
		}

		// Nobody approves their own request.
		ap, err := approvals.Request(ctx, first, admin.ApprovalOwnerRecovery, asked.body.Details.Target, "The owner account was taken over", adminconsole.ClientInfo{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := approvals.Approve(ctx, first, ap.ID, "", adminconsole.ClientInfo{}); err == nil {
			t.Fatal("the requester approved their own request")
		}
		want("asked, not approved", recoverOwner(first, org, addr, true), http.StatusPreconditionRequired, "SECOND_APPROVAL_REQUIRED")
		if _, err := approvals.Approve(ctx, second, ap.ID, "", adminconsole.ClientInfo{}); err != nil {
			t.Fatal(err)
		}

		want("another address", recoverOwner(first, org, email(), true), http.StatusPreconditionRequired, "SECOND_APPROVAL_REQUIRED")
		want("the approver, who did not ask", recoverOwner(second, org, addr, true), http.StatusPreconditionRequired, "SECOND_APPROVAL_REQUIRED")
		other, otherOwner := ownedOrg(true)
		block(otherOwner, true)
		want("another organization", recoverOwner(first, other, addr, true), http.StatusPreconditionRequired, "SECOND_APPROVAL_REQUIRED")
		want("approved", recoverOwner(first, org, strings.ToUpper(addr[:3])+addr[3:], true), http.StatusCreated, "")
	})

	t.Run("an approval of an older block does not count", func(t *testing.T) {
		org, owner := ownedOrg(true)
		block(owner, true)
		addr := email()
		approve(first, second, recoverOwner(first, org, addr, true))
		block(owner, false)
		block(owner, true)
		want("blocked again after the approval", recoverOwner(first, org, addr, true), http.StatusPreconditionRequired, "SECOND_APPROVAL_REQUIRED")
	})

	t.Run("a refused recovery gives the approval back", func(t *testing.T) {
		org, owner := ownedOrg(true)
		block(owner, true)
		taken := owner.String() + "@it.test"
		approve(first, second, recoverOwner(first, org, taken, true))
		if a := recoverOwner(first, org, taken, true); a.code != http.StatusConflict {
			t.Errorf("address in use: %d %s, want 409", a.code, a.raw)
		}
		var left int
		if err := raw.QueryRowContext(ctx, `SELECT count(*) FROM admin_approvals WHERE target LIKE '%' || $1 || '%' AND decision = 'approved' AND consumed_at IS NULL`, org).Scan(&left); err != nil || left != 1 {
			t.Errorf("approvals still usable: %d %v, want 1", left, err)
		}
	})

	// The insert reads the approval itself, under the lock: what the caller
	// passes is not enough.
	t.Run("the insert checks the approval again", func(t *testing.T) {
		org, owner := ownedOrg(true)
		block(owner, true)
		addr := email()
		approve(first, second, recoverOwner(first, org, addr, true))
		target := recoverOwner(second, org, addr, true).body.Details.Target
		var id string
		if err := raw.QueryRowContext(ctx, `SELECT id FROM admin_approvals WHERE target = $1 AND decision = 'approved'`, target).Scan(&id); err != nil {
			t.Fatal(err)
		}
		uid := uuid.NewString()
		exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'New owner')`, uid, addr)
		m, err := tenantdom.NewOwnerMembership(shared.MustIDFromString(uid), shared.MustIDFromString(org))
		if err != nil {
			t.Fatal(err)
		}
		refused := func(when string, approval string) {
			t.Helper()
			if err := insert(m, shared.MustIDFromString(approval)); !errors.Is(err, tenantdom.ErrOwnerBlockedRecently) {
				t.Errorf("%s: err = %v, want ErrOwnerBlockedRecently", when, err)
			}
		}
		refused("an approval that does not exist", uuid.NewString())
		refused("approved but not spent", id)
		exec(`UPDATE admin_approvals SET consumed_at = now() WHERE id = $1`, id)
		exec(`UPDATE admin_users SET is_active = false WHERE id = $1`, second.ID().String())
		refused("the approver is no longer an administrator", id)
		exec(`UPDATE admin_users SET is_active = true WHERE id = $1`, second.ID().String())
		exec(`UPDATE admin_users SET created_at = now() WHERE id = $1`, second.ID().String())
		refused("the approver came after the block", id)
		exec(`UPDATE admin_users SET created_at = now() - interval '1 year' WHERE id = $1`, second.ID().String())
		block(owner, false)
		block(owner, true)
		refused("blocked again after the approval was spent", id)
		exec(`UPDATE users SET blocked_at = ($2::jsonb->>'blocked_at')::timestamptz WHERE id = $1`, owner.String(), target)
		if err := insert(m, shared.MustIDFromString(id)); err != nil {
			t.Errorf("the right approval: %v", err)
		}
	})
}
