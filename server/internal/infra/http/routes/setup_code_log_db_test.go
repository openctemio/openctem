package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/platformuser"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/domain/useridentity"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The organization's entry for a setup code issued from the console says that
// the platform issued it, and stays that way when the administrator's account
// is gone.
func TestOrganizationLog_SetupCodeNamesNoAdministrator_DB(t *testing.T) {
	h := newChainHarness(t, func(h *Handlers, db *postgres.DB, _ *adminconsole.Service) {
		log := logger.NewNop()
		cipher, err := crypto.NewCipher([]byte("0123456789abcdef0123456789abcdef"))
		if err != nil {
			t.Fatal(err)
		}
		authSvc := auth.NewAuthService(postgres.NewUserRepository(db), postgres.NewSessionRepository(db.DB),
			postgres.NewRefreshTokenRepository(db.DB), postgres.NewTenantRepository(db),
			auditapp.NewAuditService(postgres.NewAuditRepository(db), log),
			config.AuthConfig{JWTSecret: "test-secret-test-secret-test-secret!", AccessTokenDuration: time.Minute,
				RefreshTokenDuration: time.Hour, SessionDuration: time.Hour}, log)
		authSvc.SetMFA(postgres.NewUserMFARepository(db), cipher, "OpenCTEM")
		authSvc.SetIdentityStore(postgres.NewUserIdentityRepository(db))
		sessions := auth.NewSessionService(postgres.NewSessionRepository(db.DB), postgres.NewRefreshTokenRepository(db.DB), log)
		dir := postgres.NewPlatformUserDirectory(db)
		svc := platformuser.NewService(postgres.NewUserRepository(db), sessions, nil, nil, dir, platformuser.Durations{})
		svc.SetSetupCodeIssuer(authSvc)
		h.AdminPlatformUser = handler.NewAdminPlatformUserHandler(dir, svc, log).WithAudit(postgres.NewAuditLogRepository(db))
		h.AdminAuditMiddleware = middleware.NewAuditMiddleware(postgres.NewAuditLogRepository(db), log)
	})
	org := h.organization(0)

	// An owner who signs in only through the company.
	owner, err := userdom.NewFederatedUser("owner-"+uuid.NewString()+"@example.com", "Owner", "", userdom.AuthProviderMicrosoft)
	if err != nil {
		t.Fatal(err)
	}
	if err := postgres.NewUserRepository(&postgres.DB{DB: h.db}).Create(t.Context(), owner); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, owner.ID().String())
	})
	ident, err := useridentity.New(owner.ID(), useridentity.Key{Issuer: "https://login.example.test/dir", Subject: uuid.NewString()})
	if err != nil {
		t.Fatal(err)
	}
	ident.Source = useridentity.SourceSSO
	if err := postgres.NewUserIdentityRepository(&postgres.DB{DB: h.db}).Create(t.Context(), ident); err != nil {
		t.Fatal(err)
	}
	h.exec(`INSERT INTO tenant_members (id, user_id, tenant_id, role) VALUES ($1, $2, $3, 'owner')`,
		uuid.NewString(), owner.ID().String(), org)

	issuer := h.newAdmin(admin.AdminRoleSuperAdmin)
	issuer.verify()
	issuer.autoStepUp = true
	email, adminID := issuer.a.Email(), issuer.a.ID().String()
	code, body := issuer.do(http.MethodPost, "/api/v1/admin/platform-users/"+owner.ID().String()+"/setup-code",
		map[string]string{"tenant_id": org, "reason": "Support case 4411: the owner gets no mail"}, true)
	if code != http.StatusOK {
		t.Fatalf("issue: %d %s", code, body)
	}

	token := h.tenantToken(org, "owner")
	get := func(path string) string {
		t.Helper()
		status, out := h.send(http.MethodGet, "/api/v1/audit-logs"+path, map[string]string{"Authorization": "Bearer " + token})
		if status != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, status, out)
		}
		return out
	}
	found := func() (ids []string) {
		t.Helper()
		var p struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(get("/?search="+url.QueryEscape("setup code was issued"))), &p); err != nil {
			t.Fatal(err)
		}
		for _, row := range p.Data {
			ids = append(ids, row.ID)
		}
		return ids
	}
	if n := len(found()); n != 1 {
		t.Errorf("a search finds %d setup code entries, want 1", n)
	}
	var id, stored string
	if err := h.db.QueryRowContext(t.Context(), `SELECT id::text, COALESCE(actor_id::text, '') || '|' || actor_email
		FROM audit_logs WHERE tenant_id = $1 AND action = 'platform_user.setup_code_issued'`, org).Scan(&id, &stored); err != nil {
		t.Fatal(err)
	}
	if stored != "|platform-admin:"+email {
		t.Errorf("stored actor %q, want the platform form and no actor id", stored)
	}

	if err := h.admins.Delete(t.Context(), issuer.a.ID()); err != nil {
		t.Fatal(err)
	}
	clean := func(what, out string) {
		t.Helper()
		for _, s := range []string{email, adminID, issuer.userID.String(), "127.0.0.1", "Go-http-client"} {
			if strings.Contains(out, s) {
				t.Errorf("%s holds %q: %s", what, s, out)
			}
		}
	}
	detail := get("/" + id)
	clean("detail", detail)
	if !strings.Contains(detail, `"actor_email":"platform-admin"`) {
		t.Errorf("detail does not say the platform acted: %s", detail)
	}
	clean("list", get("/?per_page=100"))
	// An export is also an entry of the member who made it, with their address.
	for _, format := range []string{"csv", "jsonl"} {
		for _, line := range strings.Split(get("/export?format="+format), "\n") {
			if !strings.Contains(line, "audit_log.exported") {
				clean(format, line)
			}
		}
	}
	if got := found(); len(got) != 1 {
		t.Errorf("after the deletion a search finds %d entries, want 1", len(got))
	}
	if strings.Contains(get("/?search="+url.QueryEscape(email)), id) {
		t.Error("a search for the administrator's address finds the entry")
	}
}
