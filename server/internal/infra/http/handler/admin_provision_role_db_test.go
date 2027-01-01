package handler

// Adding an administrator with a platform role is one request: both are
// written together, or neither is. Exercised through the real handler,
// services and repositories.
//
// Needs DATABASE_URL (CI's Test job provides one); skipped otherwise.

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/adminapproval"
	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	"github.com/openctemio/openctem/server/internal/app/platformrole"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// sqlAccounts creates the invited sign-in account as a users row. The other
// methods of the directory are not used by provisioning.
type sqlAccounts struct {
	adminconsole.AccountDirectory
	db *sql.DB
}

func (s sqlAccounts) CreateInvitedAccount(ctx context.Context, email, name string, ttl time.Duration) (shared.ID, adminconsole.Invitation, error) {
	id := shared.NewID()
	if _, err := s.db.ExecContext(ctx, `INSERT INTO users (id, email, name) VALUES ($1, $2, $3)`, id.String(), email, name); err != nil {
		return shared.ID{}, adminconsole.Invitation{}, err
	}
	return id, adminconsole.Invitation{Token: "t", ExpiresAt: time.Now().Add(ttl)}, nil
}

type roleGate struct {
	active  bool
	targets []string
}

func (g *roleGate) Active(context.Context, *admin.AdminUser) (bool, error) { return g.active, nil }
func (g *roleGate) Require(_ context.Context, _ *admin.AdminUser, action admin.ApprovalAction, target, _ string, _ adminconsole.ClientInfo) (*adminapproval.Grant, error) {
	g.targets = append(g.targets, string(action)+" "+target)
	return &adminapproval.Grant{SingleAdmin: true}, nil
}
func (g *roleGate) Release(context.Context, *admin.AdminUser, *adminapproval.Grant, adminconsole.ClientInfo) {
}

type roleSecond bool

func (s roleSecond) Required(context.Context) bool { return bool(s) }

func TestAdminProvisionWithPlatformRole_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	raw, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer raw.Close()
	if err := raw.PingContext(context.Background()); err != nil {
		t.Skipf("cannot reach test DB: %v", err)
	}
	pg := &postgres.DB{DB: raw}
	log := logger.NewNop()
	admins := postgres.NewAdminRepository(pg)
	svc := adminconsole.NewService(admins, postgres.NewAdminConsoleRepository(pg), postgres.NewAuditLogRepository(pg),
		crypto.NewNoOpEncryptor(), sqlAccounts{db: raw}, log)
	roles := platformrole.NewService(postgres.NewPlatformRoleRepository(pg), admins, nil, log)

	address := func() string {
		addr := "role-" + uuid.NewString()[:8] + "@example.com"
		t.Cleanup(func() {
			_, _ = raw.ExecContext(context.Background(), `DELETE FROM admin_users WHERE email = $1`, addr)
			_, _ = raw.ExecContext(context.Background(), `DELETE FROM users WHERE email = $1`, addr)
		})
		return addr
	}
	actor := func(role admin.AdminRole) *admin.AdminUser {
		a, aerr := admin.NewAdminUser(address(), "Actor", role, nil)
		if aerr != nil {
			t.Fatal(aerr)
		}
		if aerr := admins.Create(context.Background(), a); aerr != nil {
			t.Fatal(aerr)
		}
		return a
	}
	owner := actor(admin.AdminRoleSuperAdmin)

	call := func(by *admin.AdminUser, gate *roleGate, second bool, body map[string]any) (int, string) {
		h := NewAdminConsoleHandler(svc, false, log).WithApprovals(gate).WithPlatformRoles(roles, roleSecond(second))
		b, _ := json.Marshal(body)
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/admin/administrators", strings.NewReader(string(b)))
		req = req.WithContext(context.WithValue(req.Context(), middleware.AdminUserKey, by))
		rec := httptest.NewRecorder()
		h.Provision(rec, req)
		return rec.Code, rec.Body.String()
	}
	request := func(email, role string) map[string]any {
		return map[string]any{"email": email, "name": "New", "role": "readonly", "platform_role": role, "reason": "Takes over the billing desk"}
	}
	count := func(q, arg string) (n int) {
		if err := raw.QueryRowContext(context.Background(), q, arg).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	nothingCreated := func(t *testing.T, email string) {
		t.Helper()
		if n := count(`SELECT count(*) FROM admin_users WHERE email = $1`, email); n != 0 {
			t.Errorf("administrator rows = %d, want none", n)
		}
		if n := count(`SELECT count(*) FROM users WHERE email = $1`, email); n != 0 {
			t.Errorf("sign-in accounts = %d, want none", n)
		}
	}
	held := `SELECT count(*) FROM platform_role_assignments a JOIN platform_roles r ON r.id = a.role_id
		JOIN admin_users u ON u.id = a.admin_id WHERE u.email = $1 AND r.key = 'billing'`
	audited := func(action string) string {
		return `SELECT count(*) FROM admin_audit_logs WHERE action = '` + action + `' AND resource_name = $1`
	}

	t.Run("the role is given and both acts are audited", func(t *testing.T) {
		email, gate := address(), &roleGate{}
		code, body := call(owner, gate, true, request(email, "billing"))
		if code != http.StatusCreated {
			t.Fatalf("status %d: %s", code, body)
		}
		if n := count(held, email); n != 1 {
			t.Errorf("billing assignments = %d, want 1", n)
		}
		for _, a := range []string{adminconsole.ActionAdminProvisioned, platformrole.ActionAssigned} {
			if n := count(audited(a), email); n != 1 {
				t.Errorf("audit rows %s = %d, want 1", a, n)
			}
		}
		// Nobody else can approve: recorded as a single administrator's act.
		if len(gate.targets) != 1 || !strings.HasPrefix(gate.targets[0], string(admin.ApprovalPlatformRoleAssign)+" ") ||
			!strings.Contains(gate.targets[0], `"role":"billing"`) {
			t.Errorf("approval asked: %v", gate.targets)
		}
	})

	t.Run("a role that needs a second approval creates nobody", func(t *testing.T) {
		email := address()
		code, body := call(owner, &roleGate{active: true}, true, request(email, "billing"))
		if code != http.StatusConflict || !strings.Contains(body, "ROLE_NEEDS_APPROVAL") {
			t.Errorf("want 409 ROLE_NEEDS_APPROVAL, got %d %s", code, body)
		}
		nothingCreated(t, email)
	})

	t.Run("with the second approval turned off the role is given", func(t *testing.T) {
		email := address()
		code, body := call(owner, &roleGate{active: true}, false, request(email, "billing"))
		if code != http.StatusCreated || count(held, email) != 1 {
			t.Errorf("status %d: %s", code, body)
		}
	})

	t.Run("who may not give roles creates nobody", func(t *testing.T) {
		email := address()
		code, body := call(actor(admin.AdminRoleOpsAdmin), &roleGate{}, true, request(email, "billing"))
		if code != http.StatusForbidden {
			t.Errorf("want 403, got %d %s", code, body)
		}
		nothingCreated(t, email)
	})

	t.Run("a role that cannot be given creates nobody", func(t *testing.T) {
		for name, change := range map[string]map[string]any{
			"unknown role": {"platform_role": "nope"},
			"base role":    {"platform_role": "platform_owner"},
			"no reason":    {"reason": ""},
			"break-glass":  {"role": "super_admin", "break_glass": true},
		} {
			email := address()
			req := request(email, "billing")
			for k, v := range change {
				req[k] = v
			}
			code, body := call(owner, &roleGate{}, true, req)
			if code != http.StatusBadRequest {
				t.Errorf("%s: want 400, got %d %s", name, code, body)
			}
			nothingCreated(t, email)
		}
	})
}
