package mcpoauth_test

// A connection approved before the person's sign-in credentials changed does
// not work after the change, whether or not the clean-up that follows the
// change ran (docs/architecture/mcp-authorization.md).

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	mcpoauthdom "github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func (h *harness) mustRefuse(tok *mcpoauth.TokenResponse) {
	h.t.Helper()
	if _, err := h.principal(tok.AccessToken); !errors.Is(err, mcpoauth.ErrInvalidToken) {
		h.t.Errorf("access token after the change: %v, want refused", err)
	}
	if _, oerr := h.refresh(tok.RefreshToken, nil); oerr == nil || oerr.Code != "invalid_grant" {
		h.t.Errorf("refresh after the change: %v, want invalid_grant", oerr)
	}
}

// Each change of a credential ends the connections by itself: no clean-up
// runs in this test.
func TestCredentialChangeEndsConnectionsByItself(t *testing.T) {
	ctx := context.Background()
	const enroll = `INSERT INTO user_mfa (user_id, pending_secret_encrypted, pending_created_at) VALUES ($1, 'x', NOW())
		ON CONFLICT (user_id) DO UPDATE SET pending_secret_encrypted = 'x'`
	users := func(h *harness) *postgres.UserRepository { return postgres.NewUserRepository(&postgres.DB{DB: h.db}) }
	factors := func(h *harness) *postgres.UserMFARepository {
		return postgres.NewUserMFARepository(&postgres.DB{DB: h.db})
	}
	for name, tc := range map[string]struct {
		prepare, change func(h *harness, user shared.ID) error
	}{
		"password": {change: func(h *harness, u shared.ID) error { return users(h).UpdatePasswordHash(ctx, u, "new-hash") }},
		"two-factor on": {
			prepare: func(h *harness, u shared.ID) error { h.exec(enroll, u.String()); return nil },
			change:  func(h *harness, u shared.ID) error { _, err := factors(h).Activate(ctx, u, "x", 1, nil); return err },
		},
		"authenticator replaced": {
			prepare: func(h *harness, u shared.ID) error {
				h.exec(enroll, u.String())
				h.exec(`UPDATE user_mfa SET enabled = true WHERE user_id = $1`, u.String())
				return nil
			},
			change: func(h *harness, u shared.ID) error {
				_, err := factors(h).ReplaceActive(ctx, u, "x", 1, nil)
				return err
			},
		},
		"two-factor off": {
			prepare: func(h *harness, u shared.ID) error {
				h.exec(enroll, u.String())
				h.exec(`UPDATE user_mfa SET enabled = true WHERE user_id = $1`, u.String())
				return nil
			},
			change: func(h *harness, u shared.ID) error { return factors(h).Disable(ctx, u) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			user := h.member(h.tenant, "owner")
			h.join(h.other, user.String(), "member")
			bystander := h.member(h.tenant, "owner")
			if tc.prepare != nil {
				if err := tc.prepare(h, user); err != nil {
					t.Fatal(err)
				}
			}
			here, there, others := h.connect(user, h.tenant), h.connect(user, h.other), h.connect(bystander, h.tenant)
			code := h.approve(user, h.tenant, authorizeQuery(nil))

			if err := tc.change(h, user); err != nil {
				t.Fatal(err)
			}
			h.mustRefuse(here)
			h.mustRefuse(there)
			if _, oerr := h.exchange(code, verifier, nil); oerr == nil || oerr.Code != "invalid_grant" {
				t.Errorf("a code approved before the change: %v, want invalid_grant", oerr)
			}
			if _, err := h.principal(others.AccessToken); err != nil {
				t.Errorf("another person's connection ended: %v", err)
			}
			if _, err := h.principal(h.connect(user, h.tenant).AccessToken); err != nil {
				t.Errorf("a connection approved after the change: %v", err)
			}
		})
	}
}

// A connection that ended this way is not listed as live.
func TestEndedConnectionIsNotListed(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	user := h.member(h.tenant, "owner")
	h.connect(user, h.tenant)
	if err := postgres.NewUserRepository(&postgres.DB{DB: h.db}).UpdatePasswordHash(ctx, user, "new-hash"); err != nil {
		t.Fatal(err)
	}
	list, err := h.svc.ListConnections(ctx, shared.MustIDFromString(h.tenant), &user)
	if err != nil || len(list) != 0 {
		t.Errorf("listed after the change: %d %v, want none", len(list), err)
	}
}

// stubbornRepo fails the first n clean-ups.
type stubbornRepo struct {
	mcpoauthdom.Repository
	mu   sync.Mutex
	fail int
}

func (r *stubbornRepo) RevokeGrantsByUser(ctx context.Context, u shared.ID, reason string, now time.Time) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail > 0 {
		r.fail--
		return 0, errors.New("connection reset")
	}
	return r.Repository.RevokeGrantsByUser(ctx, u, reason, now)
}

type auditRecorder struct {
	mu     sync.Mutex
	events []audit.AuditEvent
}

func (a *auditRecorder) LogEvent(_ context.Context, _ audit.AuditContext, e audit.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, e)
	return nil
}

func TestRevokeUserGrantsTriesAgain(t *testing.T) {
	h := newHarness(t)
	user := h.member(h.tenant, "owner")
	tok := h.connect(user, h.tenant)
	rec := &auditRecorder{}
	cfg := h.cfg
	cfg.Audit = rec
	repo := &stubbornRepo{Repository: h.cfg.Repository, fail: 2}
	cfg.Repository = repo
	svc, err := mcpoauth.NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := svc.RevokeUserGrants(context.Background(), user); err != nil || n != 1 {
		t.Errorf("clean-up after two failures: %d %v, want 1", n, err)
	}
	h.mustRefuse(tok)

	// A clean-up that keeps failing is reported and audited.
	rec.events, repo.fail = nil, 1000
	if _, err := svc.RevokeUserGrants(context.Background(), user); err == nil {
		t.Error("a clean-up that never worked reports success")
	}
	if len(rec.events) != 1 {
		t.Errorf("%d audit entries for a clean-up that failed, want 1", len(rec.events))
	}
}

// "Sign out everywhere" has no credential write of its own: the clean-up
// itself records the time, so a redemption under way finds it.
func TestRevocationReachesARedemptionUnderWay(t *testing.T) {
	h := newHarness(t)
	user := h.member(h.tenant, "owner")
	code := h.approve(user, h.tenant, authorizeQuery(nil))
	cfg := h.cfg
	cfg.Members = membersThen{cfg.Members, func() {
		if _, err := h.svc.RevokeUserGrants(context.Background(), user); err != nil {
			t.Error(err)
		}
	}}
	svc, err := mcpoauth.NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	plain := h.svc
	h.svc = svc
	tok, oerr := h.exchange(code, verifier, nil)
	h.svc = plain
	if oerr == nil {
		if _, err := h.principal(tok.AccessToken); err == nil {
			t.Error("a connection was made from an approval that was withdrawn meanwhile")
		}
	}
}

// membersThen runs then after the membership check, in the middle of a
// redemption.
type membersThen struct {
	inner interface {
		IsActiveMember(ctx context.Context, tenantID, userID shared.ID) (bool, error)
	}
	then func()
}

func (m membersThen) IsActiveMember(ctx context.Context, tenantID, userID shared.ID) (bool, error) {
	ok, err := m.inner.IsActiveMember(ctx, tenantID, userID)
	m.then()
	return ok, err
}
