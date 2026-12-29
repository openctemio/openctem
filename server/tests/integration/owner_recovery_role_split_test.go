package integration

// Owner recovery soon after a block, under the roles of production: the
// approvals belong to the console role, the organization to the app role. The
// recovery uses both, through the real handler, services and repositories
// (docs/architecture/user-onboarding.md, "Owner recovery"). Needs what
// bootstrapSplitRoles needs.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/adminapproval"
	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

type splitStepUp struct{}

func (splitStepUp) StepUp(context.Context, *admin.AdminUser, string, string, adminconsole.ClientInfo) error {
	return nil
}

type splitMailer struct{}

func (splitMailer) CanDeliverTo(context.Context, string) bool { return true }
func (splitMailer) SendAccountSetupEmail(context.Context, string, string, string, string, string, time.Duration) error {
	return nil
}

func TestOwnerRecovery_ConsoleRoleSplit(t *testing.T) {
	db := bootstrapSplitRoles(t)
	ctx := t.Context()
	log := logger.NewNop()
	app, console := &postgres.DB{DB: db.app}, &postgres.DB{DB: db.console}

	denied := func(err error) bool {
		var pqErr *pq.Error
		return errors.As(err, &pqErr) && pqErr.Code == "42501"
	}
	// The model under test: the app role cannot read an approval.
	if _, err := db.app.ExecContext(ctx, `SELECT count(*) FROM admin_approvals`); !denied(err) {
		t.Fatalf("app role read admin_approvals: %v (want 42501)", err)
	}

	tenants, users := postgres.NewTenantRepository(app), postgres.NewUserRepository(app)
	admins, approvalRepo := postgres.NewAdminRepository(console), postgres.NewAdminApprovalRepository(console)
	approvals := adminapproval.NewService(approvalRepo, admins, postgres.NewAuditLogRepository(app), log)
	approvals.SetOwnerSince(approvalRepo.PlatformOwnerSinceBefore)
	platformOwner := func(name string) *admin.AdminUser {
		t.Helper()
		a, err := admin.NewAdminUser(name+"@op.example", name, admin.AdminRoleSuperAdmin, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := admins.Create(ctx, a); err != nil {
			t.Fatal(err)
		}
		return a
	}
	first, second := platformOwner("first"), platformOwner("second")

	blockedOrg := func() string {
		t.Helper()
		org, owner := uuid.NewString(), uuid.NewString()
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO tenants (id, name, slug) VALUES ($1, 'Split', $2)`, []any{org, "split-" + org[:13]}},
			{`INSERT INTO users (id, email, name, status, auth_provider, password_hash) VALUES ($1, $2, 'Owner', 'active', 'local', 'x')`, []any{owner, owner + "@it.test"}},
			{`INSERT INTO tenant_members (id, user_id, tenant_id, role, status) VALUES ($1, $2, $3, 'owner', 'active')`, []any{uuid.NewString(), owner, org}},
		} {
			if _, err := db.app.ExecContext(ctx, q.sql, q.args...); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := postgres.NewPlatformUserDirectory(app).SetBlocked(ctx, shared.MustIDFromString(owner), true, nil, "test"); err != nil {
			t.Fatal(err)
		}
		return org
	}
	recoverOwner := func(org, email string, hold tenantapp.HoldOwnerRecoveryFunc) (int, string) {
		t.Helper()
		prov := tenantapp.NewUserProvisioningService(tenants, users, nil, splitMailer{}, nil, log)
		prov.SetOwnerRecoveryApprovals(hold)
		h := handler.NewAdminOrganizationHandler(postgres.NewAdminOrganizationRepository(app), tenantapp.NewTenantService(tenants, log), users, validator.New(), log).
			WithUserProvisioning(prov).WithStepUp(splitStepUp{}).WithApprovals(approvals)
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/admin/tenants/"+org+"/users",
			strings.NewReader(`{"email":"`+email+`","recovery":true,"reason":"The owner account was taken over; ticket 4411","totp_code":"123456"}`))
		req.SetPathValue(middleware.AdminTenantParam, org)
		c := context.WithValue(req.Context(), middleware.AdminRoleKey, string(first.Role()))
		rec := httptest.NewRecorder()
		h.CreateUser(rec, req.WithContext(context.WithValue(c, middleware.AdminUserKey, first)))
		return rec.Code, rec.Body.String()
	}
	approve := func(body string) shared.ID {
		t.Helper()
		var asked struct {
			Details handler.SecondApprovalDetails `json:"details"`
		}
		if err := json.Unmarshal([]byte(body), &asked); err != nil {
			t.Fatal(err)
		}
		ap, err := approvals.Request(ctx, first, admin.ApprovalOwnerRecovery, asked.Details.Target, "The owner account was taken over", adminconsole.ClientInfo{})
		if err != nil {
			t.Fatalf("ask: %v", err)
		}
		if _, err := approvals.Approve(ctx, second, ap.ID, "", adminconsole.ClientInfo{}); err != nil {
			t.Fatalf("approve: %v", err)
		}
		return ap.ID
	}
	count := func(c *sql.DB, q string, args ...any) (n int) {
		t.Helper()
		if err := c.QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	const accounts = `SELECT count(*) FROM users WHERE email = $1`
	const unspent = `SELECT count(*) FROM admin_approvals WHERE id = $1 AND decision = 'approved' AND consumed_at IS NULL`

	org, email := blockedOrg(), "new-owner@it.test"
	code, body := recoverOwner(org, email, approvalRepo.HoldOwnerRecovery)
	if code != http.StatusPreconditionRequired {
		t.Fatalf("not approved yet: %d %s, want 428", code, body)
	}
	approval := approve(body)

	// An approval that cannot be read opens nothing, and is given back.
	unreadable := postgres.NewAdminApprovalRepository(app).HoldOwnerRecovery
	if _, _, err := unreadable(ctx, approval, shared.MustIDFromString(org), email, time.Now()); !denied(err) {
		t.Fatalf("the app role held an approval: %v (want 42501)", err)
	}
	for when, hold := range map[string]tenantapp.HoldOwnerRecoveryFunc{"unreadable": unreadable, "not wired": nil} {
		code, body := recoverOwner(org, email, hold)
		if code < 400 || strings.Contains(body, "admin_approvals") {
			t.Errorf("%s: %d %s, want a refusal that names no table", when, code, body)
		}
		if n := count(db.app, accounts, email); n != 0 {
			t.Errorf("%s: %d accounts left, want 0", when, n)
		}
		if n := count(db.console, unspent, approval.String()); n != 1 {
			t.Errorf("%s: the approval was not given back", when)
		}
	}

	// The approval and its approver stay as they are until the owner is in.
	held := false
	hold := func(ctx context.Context, id, tenantID shared.ID, email string, blockedAt time.Time) (bool, func(), error) {
		ok, release, err := approvalRepo.HoldOwnerRecovery(ctx, id, tenantID, email, blockedAt)
		if !ok || err != nil {
			return ok, release, err
		}
		held = true
		for _, q := range []string{
			`UPDATE admin_approvals SET consumed_at = NULL WHERE id = '` + id.String() + `'`,
			`UPDATE admin_users SET is_active = false WHERE id = '` + second.ID().String() + `'`,
		} {
			tx, err := db.console.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = tx.ExecContext(ctx, `SET LOCAL lock_timeout = '200ms'`)
			var pqErr *pq.Error
			if _, err := tx.ExecContext(ctx, q); !errors.As(err, &pqErr) || pqErr.Code != "55P03" {
				t.Errorf("changed while held: %s: %v (want 55P03)", q, err)
			}
			_ = tx.Rollback()
		}
		return ok, release, nil
	}
	if code, body := recoverOwner(org, email, hold); code != http.StatusCreated || !held {
		t.Fatalf("approved: %d %s (held %v), want 201", code, body, held)
	}
	if n := count(db.app, accounts, email); n != 1 {
		t.Errorf("%d accounts, want 1", n)
	}
	// Spent once: the lock is gone and the approval opens nothing again.
	if n := count(db.console, unspent, approval.String()); n != 0 {
		t.Error("the approval can be used again")
	}
	if _, err := db.console.ExecContext(ctx, `UPDATE admin_users SET name = 'Second' WHERE id = $1`, second.ID().String()); err != nil {
		t.Errorf("the approver is still locked: %v", err)
	}
	if code, body := recoverOwner(org, "another@it.test", approvalRepo.HoldOwnerRecovery); code != http.StatusConflict {
		t.Errorf("again: %d %s, want 409", code, body)
	}
}
