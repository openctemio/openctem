package handler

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

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A password link names its account. The form sends that address with the
// token: a pair that does not match is refused like an invalid link, changes
// nothing, and leaves the link usable
// (docs/specs/sign-in-with-the-right-password.md, R3 and R4).
func TestResetPassword_AddressOfTheLink_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	raw, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer raw.Close()
	ctx := context.Background()
	if err := raw.PingContext(ctx); err != nil {
		t.Skipf("cannot reach test DB: %v", err)
	}
	pg := &postgres.DB{DB: raw}
	log := logger.NewNop()
	cfg := config.AuthConfig{JWTSecret: "reset-address-test-secret-0123456789abcdef", JWTIssuer: "test",
		AccessTokenDuration: time.Hour, RefreshTokenDuration: time.Hour, SessionDuration: time.Hour, PasswordResetDuration: time.Hour}
	svc := auth.NewAuthService(postgres.NewUserRepository(pg), postgres.NewSessionRepository(raw), postgres.NewRefreshTokenRepository(raw),
		postgres.NewTenantRepository(pg), auditapp.NewAuditService(postgres.NewAuditRepository(pg), log), cfg, log)
	h := NewLocalAuthHandler(svc, nil, nil, cfg, log)

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := raw.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	link := func(t *testing.T) (id, email, token string) {
		t.Helper()
		id = uuid.NewString()
		email, token = "reset+"+id[:8]+"@it.test", "link-"+id
		exec(`INSERT INTO users (id, email, name, auth_provider, password_hash, password_reset_token, password_reset_expires_at)
			VALUES ($1, $2, 'Reset', 'local', 'old-hash', $3, now() + interval '1 hour')`, id, email, crypto.HashToken(token))
		t.Cleanup(func() { exec(`DELETE FROM users WHERE id = $1`, id) })
		return id, email, token
	}
	post := func(body map[string]string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		rec := httptest.NewRecorder()
		h.ResetPassword(rec, httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/auth/reset-password", strings.NewReader(string(b))))
		return rec
	}
	hash := func(id string) (v string) {
		if err := raw.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE id = $1`, id).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	const pw = "Correct-Horse-Battery-9"

	t.Run("another address: the invalid-link answer, and the link still works", func(t *testing.T) {
		id, email, token := link(t)
		_, other, _ := link(t)
		unknown := post(map[string]string{"token": "no-such-token", "new_password": pw, "email": email})
		for _, wrong := range []string{other, "nobody@it.test", "not an address"} {
			rec := post(map[string]string{"token": token, "new_password": pw, "email": wrong})
			if rec.Code != unknown.Code || rec.Body.String() != unknown.Body.String() {
				t.Fatalf("%q: %d %s, want the invalid-link answer %d %s", wrong, rec.Code, rec.Body, unknown.Code, unknown.Body)
			}
			if strings.Contains(rec.Body.String(), email) {
				t.Fatalf("the answer names the account: %s", rec.Body)
			}
		}
		if hash(id) != "old-hash" {
			t.Fatal("a refused pair changed the password")
		}
		if rec := post(map[string]string{"token": token, "new_password": pw, "email": " " + strings.ToUpper(email)}); rec.Code != http.StatusOK {
			t.Fatalf("the right address afterwards: %d %s", rec.Code, rec.Body)
		}
	})

	t.Run("a link without an address works", func(t *testing.T) {
		id, _, token := link(t)
		if rec := post(map[string]string{"token": token, "new_password": pw}); rec.Code != http.StatusOK || hash(id) == "old-hash" {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
	})

	t.Run("the address changed after the link was made: a new link is needed", func(t *testing.T) {
		id, email, token := link(t)
		exec(`UPDATE users SET email = $2 WHERE id = $1`, id, "new-"+email)
		if rec := post(map[string]string{"token": token, "new_password": pw, "email": email}); rec.Code == http.StatusOK || hash(id) != "old-hash" {
			t.Fatalf("the link for the old address set a password: %d", rec.Code)
		}
	})
}
