package server

// An open console session and the state of its sign-in account
// (docs/specs/sign-in-with-the-right-password.md, R19). Needs DATABASE_URL.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func TestConsoleSession_FollowsTheAccount_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	raw, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	ctx := context.Background()
	pg := &postgres.DB{DB: raw}
	log := logger.NewNop()
	authSvc := authapp.NewAuthService(postgres.NewUserRepository(pg), postgres.NewSessionRepository(raw),
		postgres.NewRefreshTokenRepository(raw), postgres.NewTenantRepository(pg),
		auditapp.NewAuditService(postgres.NewAuditRepository(pg), log),
		config.AuthConfig{JWTSecret: "console-session-test-secret-0123456789abcdef", JWTIssuer: "test"}, log)
	console := postgres.NewAdminConsoleRepository(pg)
	svc := adminconsole.NewService(postgres.NewAdminRepository(pg), console, nil, crypto.NewNoOpEncryptor(),
		adminAccountDirectory{auth: authSvc}, log)

	exec := func(t *testing.T, q string, args ...any) {
		t.Helper()
		if _, err := raw.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	// open returns a verified console session of a new administrator.
	open := func(t *testing.T) (userID, token string) {
		t.Helper()
		userID, adminID := uuid.NewString(), uuid.NewString()
		addr := "console-" + userID[:8] + "@it.test"
		exec(t, `INSERT INTO users (id, email, name, auth_provider, status, email_verified)
			VALUES ($1, $2, 'Console admin', 'local', 'active', TRUE)`, userID, addr)
		exec(t, `INSERT INTO admin_users (id, email, name, role, is_active, user_id)
			VALUES ($1, $2, 'Console admin', 'super_admin', TRUE, $3)`, adminID, addr, userID)
		t.Cleanup(func() {
			exec(t, `DELETE FROM admin_users WHERE id = $1`, adminID)
			exec(t, `DELETE FROM users WHERE id = $1`, userID)
		})
		token = "console-session-" + uuid.NewString()
		sum := sha256.Sum256([]byte(token))
		aid, err := shared.IDFromString(adminID)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		if err := console.CreateSession(ctx, &admin.Session{
			ID: shared.NewID(), AdminID: aid, TokenHash: hex.EncodeToString(sum[:]), MFAVerified: true,
			CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastSeenAt: now,
			AuthMethod: admin.AuthMethodPassword,
		}); err != nil {
			t.Fatalf("create session: %v", err)
		}
		if _, err := svc.Authenticate(ctx, token); err != nil {
			t.Fatalf("fresh session: %v", err)
		}
		return userID, token
	}

	t.Run("a temporary sign-in pause keeps the session", func(t *testing.T) {
		userID, token := open(t)
		exec(t, `UPDATE users SET failed_login_attempts = 5, locked_until = NOW() + INTERVAL '15 minutes' WHERE id = $1`, userID)
		if _, err := svc.Authenticate(ctx, token); err != nil {
			t.Fatalf("the open session ended: %v", err)
		}
	})

	// A pause after wrong passwords is anyone's to cause: it does not decide
	// who may be promoted.
	t.Run("a temporary sign-in pause does not block promotion", func(t *testing.T) {
		userID, _ := open(t)
		exec(t, `UPDATE users SET failed_login_attempts = 20, locked_until = NOW() + INTERVAL '1 hour' WHERE id = $1`, userID)
		id, err := shared.IDFromString(userID)
		if err != nil {
			t.Fatal(err)
		}
		a, err := adminAccountDirectory{auth: authSvc}.PromotionAccountByID(ctx, id)
		if err != nil || !a.CanSignIn {
			t.Fatalf("promotion account: %+v %v, want able to sign in", a, err)
		}
	})

	for name, change := range map[string]string{
		"a suspended account ends it at once":   `UPDATE users SET status = 'suspended' WHERE id = $1`,
		"a deactivated account ends it at once": `UPDATE users SET status = 'inactive' WHERE id = $1`,
	} {
		t.Run(name, func(t *testing.T) {
			userID, token := open(t)
			exec(t, change, userID)
			if _, err := svc.Authenticate(ctx, token); err == nil {
				t.Fatal("the session still works")
			}
		})
	}
}
