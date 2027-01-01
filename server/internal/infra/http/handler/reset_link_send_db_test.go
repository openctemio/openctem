package handler

// A password reset mail that could not be sent does not start the wait before
// the next one.
//
// Needs DATABASE_URL (CI's Test job provides one); skipped otherwise.

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/email"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// flakySender refuses mail until it is told to work.
type flakySender struct {
	mu      sync.Mutex
	works   bool
	tried   int
	arrived int
}

func (s *flakySender) Send(context.Context, *email.Message) error { return s.deliver() }
func (s *flakySender) SendTemplate(context.Context, string, email.Template, any) error {
	return s.deliver()
}
func (s *flakySender) IsConfigured() bool { return true }

func (s *flakySender) deliver() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tried++
	if !s.works {
		return errors.New("relay unavailable")
	}
	s.arrived++
	return nil
}

func (s *flakySender) counts() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tried, s.arrived
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
	}
}

func TestForgotPassword_AFailedSendDoesNotStartTheWait_DB(t *testing.T) {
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
	ctx := context.Background()
	pg := &postgres.DB{DB: raw}
	log := logger.NewNop()
	users := postgres.NewUserRepository(pg)
	cfg := config.AuthConfig{JWTSecret: "test-secret-test-secret-test-secret!", PasswordResetDuration: time.Hour}
	authSvc := auth.NewAuthService(users, postgres.NewSessionRepository(raw), postgres.NewRefreshTokenRepository(raw),
		postgres.NewTenantRepository(pg), auditapp.NewAuditService(postgres.NewAuditRepository(pg), log), cfg, log)
	sender := &flakySender{}
	h := NewLocalAuthHandler(authSvc, nil, auth.NewEmailService(sender, config.SMTPConfig{BaseURL: "https://app.example.com"}, "App", log), cfg, log)

	u, err := userdom.NewLocalUser("send-"+uuid.NewString()+"@lock.example", "Send", "x")
	if err != nil {
		t.Fatal(err)
	}
	u.VerifyEmail()
	if err := users.Create(ctx, u); err != nil {
		t.Fatal(err)
	}
	waiting := func() bool {
		var w bool
		if err := raw.QueryRowContext(ctx, `SELECT mail_reset_sent_at IS NOT NULL FROM users WHERE id = $1`, u.ID().String()).Scan(&w); err != nil {
			t.Fatal(err)
		}
		return w
	}
	ask := func() string {
		rec := httptest.NewRecorder()
		h.ForgotPassword(rec, httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/auth/forgot-password",
			strings.NewReader(`{"email":"`+u.Email()+`"}`)))
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body)
		}
		return rec.Body.String()
	}

	first := ask()
	eventually(t, "no send was tried", func() bool { tried, _ := sender.counts(); return tried == 1 })
	eventually(t, "a failed send still holds back the next one", func() bool { return !waiting() })

	sender.mu.Lock()
	sender.works = true
	sender.mu.Unlock()
	if second := ask(); second != first {
		t.Fatalf("answers differ: %q and %q", first, second)
	}
	eventually(t, "no mail after asking again", func() bool { _, arrived := sender.counts(); return arrived == 1 })
	if !waiting() {
		t.Fatal("a sent mail does not start the wait")
	}
}
