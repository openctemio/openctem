package handler

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/lib/pq"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type connectionNotices struct {
	auth.SSOChangeMailer
	mu   sync.Mutex
	told []shared.ID
}

func (c *connectionNotices) Notify(_ context.Context, p notificationdom.NotificationParams) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p.Message != nil && p.Message.Code == "sso.connection_changed" {
		c.told = append(c.told, *p.AudienceID)
	}
	return nil
}

func (c *connectionNotices) NotifySSODraftWaiting(context.Context, string, string, string, string, string, string) {
}

func (c *connectionNotices) NotifySSOConnectionChanged(context.Context, string, string, string, string, auth.ConnectionChange) {
}

func (c *connectionNotices) NotifySSOChangePending(context.Context, string, string, string, string, string) {
}

// A connection the platform removes, and one an owner approves, tells the
// organization's active owners and nobody else, and is in both audit logs.
func TestSSOConnectionChange_BothLogsAndOwners_DB(t *testing.T) {
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	raw, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	ctx := context.Background()
	if err := raw.PingContext(ctx); err != nil {
		t.Skipf("cannot reach test DB: %v", err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := raw.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		if err := raw.QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n
	}

	pg, log := &postgres.DB{DB: raw}, logger.NewNop()
	tenants, users, platformLog := postgres.NewTenantRepository(pg), postgres.NewUserRepository(pg), postgres.NewAuditLogRepository(pg)
	orgLog := auditapp.NewAuditService(postgres.NewAuditRepository(pg), log)
	sso := auth.NewSSOService(postgres.NewIdentityProviderRepository(pg), tenants, users, postgres.NewSessionRepository(raw),
		postgres.NewRefreshTokenRepository(raw), crypto.NewNoOpEncryptor(), config.AuthConfig{JWTSecret: strings.Repeat("s", 64)}, log)
	saml := auth.NewSAMLService(postgres.NewSAMLProviderRepository(pg), tenants, sso, log)
	changes := auth.NewSSOChangeService(postgres.NewSSOChangeRepository(pg), saml, sso, tenants, tenants, log)
	sent := &connectionNotices{}
	changes.SetNotificationService(sent)
	changes.SetMailer(sent)
	ssoH := NewSSOHandler(sso, log)
	ssoH.SetChangeApproval(changes)
	ssoH.SetAuditService(orgLog)
	decideH := NewSSOChangeHandler(changes, orgLog, log)
	decideH.SetPlatformLog(platformLog)

	adminID := shared.NewID()
	exec(`INSERT INTO admin_users (id, email, name, role) VALUES ($1::uuid, $1::text || '@it.test', 'IT admin', 'super_admin')`, adminID.String())
	t.Cleanup(func() { _, _ = raw.ExecContext(ctx, `DELETE FROM admin_users WHERE id = $1`, adminID.String()) })
	platformAdmin := admin.Reconstitute(adminID, adminID.String()+"@it.test", "IT admin", admin.AdminRoleSuperAdmin,
		true, nil, nil, "", 0, nil, nil, "", time.Now(), nil, time.Now())

	org, other := shared.NewID(), shared.NewID()
	for _, id := range []shared.ID{org, other} {
		exec(`INSERT INTO tenants (id, name, slug) VALUES ($1::uuid, 'Connection IT', 'conn-' || $1::text)`, id.String())
		t.Cleanup(func() { _, _ = raw.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, id.String()) })
	}
	member := func(tenantID shared.ID, role, status string) shared.ID {
		id := shared.NewID()
		exec(`INSERT INTO users (id, email, name) VALUES ($1::uuid, $1::text || '@it.test', 'm')`, id.String())
		t.Cleanup(func() { _, _ = raw.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, id.String()) })
		exec(`INSERT INTO tenant_members (user_id, tenant_id, role, status) VALUES ($1, $2, $3, $4)`, id.String(), tenantID.String(), role, status)
		return id
	}
	want := []shared.ID{member(org, "owner", "active"), member(org, "owner", "active")}
	member(org, "owner", "suspended")
	member(org, "admin", "active")
	member(other, "owner", "active")
	told := func(what string) {
		t.Helper()
		if len(sent.told) != 2 || !slices.Contains(sent.told, want[0]) || !slices.Contains(sent.told, want[1]) {
			t.Errorf("%s: told %v, want the two active owners %v", what, sent.told, want)
		}
		sent.told = nil
	}

	asPlatform := func(method, body, id string) *http.Request {
		r := httptest.NewRequestWithContext(ctx, method, "/x", strings.NewReader(body))
		r.SetPathValue("id", id)
		c := context.WithValue(r.Context(), middleware.AdminUserKey, platformAdmin)
		return r.WithContext(context.WithValue(c, middleware.TenantIDKey, org.String()))
	}
	provider := shared.NewID().String()
	exec(`INSERT INTO tenant_identity_providers (id, tenant_id, provider, display_name, client_id, client_secret_encrypted, is_active)
		VALUES ($1, $2, 'google_workspace', 'Corp Google', 'c', 's', true)`, provider, org.String())

	// The platform proposes; nobody is told of a change until an owner applies it.
	w := httptest.NewRecorder()
	ssoH.UpdateProvider(w, asPlatform(http.MethodPut, `{"display_name":"Corp"}`, provider))
	if w.Code != http.StatusAccepted || len(sent.told) != 0 {
		t.Fatalf("proposal: %d %s, told %v", w.Code, w.Body, sent.told)
	}
	var changeID string
	if err := raw.QueryRowContext(ctx, `SELECT id FROM sso_pending_changes WHERE tenant_id = $1`, org.String()).Scan(&changeID); err != nil {
		t.Fatal(err)
	}
	owner, err := users.GetByID(ctx, want[0])
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/x", nil)
	r.SetPathValue("changeId", changeID)
	c := context.WithValue(r.Context(), middleware.TeamIDKey, org)
	w = httptest.NewRecorder()
	decideH.Approve(w, r.WithContext(context.WithValue(c, middleware.LocalUserKey, owner)))
	if w.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", w.Code, w.Body)
	}
	told("approved")
	if n := count(`SELECT COUNT(*) FROM admin_audit_logs WHERE action = 'organization.sso_change_approved' AND resource_id = $1`, org.String()); n != 1 {
		t.Errorf("%d entries in the platform's log for the approval, want 1", n)
	}
	if n := count(`SELECT COUNT(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'sso.change_approved'`, org.String()); n != 1 {
		t.Errorf("%d entries in the organization's log for the approval, want 1", n)
	}

	// A change that is refused tells nobody.
	w = httptest.NewRecorder()
	ssoH.DeleteProvider(w, asPlatform(http.MethodDelete, "", shared.NewID().String()))
	if w.Code != http.StatusNotFound || len(sent.told) != 0 {
		t.Fatalf("unknown connection: %d, told %v", w.Code, sent.told)
	}
	w = httptest.NewRecorder()
	ssoH.DeleteProvider(w, asPlatform(http.MethodDelete, "", provider))
	if w.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	told("removed by the platform")
	if n := count(`SELECT COUNT(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'sso.identity_provider_deleted'`, org.String()); n != 1 {
		t.Errorf("%d entries in the organization's log for the removal, want 1", n)
	}
}
