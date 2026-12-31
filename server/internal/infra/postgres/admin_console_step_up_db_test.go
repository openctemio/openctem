package postgres

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A verified console session records its step-up time and reads it back; a
// pending session (TOTP step not done) is never marked. Requires DATABASE_URL.
func TestAdminConsoleSessionStepUp_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set")
	}
	raw, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	if err := raw.Ping(); err != nil {
		testdb.Skipf(t, "cannot reach DATABASE_URL: %v", err)
	}
	ctx := context.Background()
	repo := NewAdminConsoleRepository(&DB{DB: raw})

	adminID := uuid.NewString()
	if _, err := raw.ExecContext(ctx, `INSERT INTO admin_users (id, email, name, role) VALUES ($1, $2, 'Step-up IT', 'super_admin')`,
		adminID, "stepup-"+adminID[:8]+"@example.com"); err != nil {
		t.Fatalf("seed admin: %v", err)
	}
	t.Cleanup(func() {
		_, _ = raw.ExecContext(ctx, `DELETE FROM admin_sessions WHERE admin_id = $1`, adminID)
		_, _ = raw.ExecContext(ctx, `DELETE FROM admin_users WHERE id = $1`, adminID)
	})
	aid, _ := shared.IDFromString(adminID)
	now := time.Now().UTC().Truncate(time.Microsecond)
	session := func(verified bool) *admin.Session {
		s := &admin.Session{ID: shared.NewID(), AdminID: aid, TokenHash: uuid.NewString(), MFAVerified: verified,
			CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastSeenAt: now, AuthMethod: admin.AuthMethodPassword}
		if err := repo.CreateSession(ctx, s); err != nil {
			t.Fatalf("create session: %v", err)
		}
		return s
	}

	verified := session(true)
	got, err := repo.GetSessionByTokenHash(ctx, verified.TokenHash)
	if err != nil || got.StepUpAt != nil {
		t.Fatalf("new session: step_up_at %v, err %v; want nil", got.StepUpAt, err)
	}
	if err := repo.MarkSessionStepUp(ctx, verified.ID, now); err != nil {
		t.Fatalf("mark: %v", err)
	}
	got, _ = repo.GetSessionByTokenHash(ctx, verified.TokenHash)
	if got.StepUpAt == nil || !got.StepUpAt.Equal(now) || !got.SteppedUp(now.Add(time.Minute)) {
		t.Fatalf("marked session: step_up_at %v, want %v inside the window", got.StepUpAt, now)
	}

	pending := session(false)
	if err := repo.MarkSessionStepUp(ctx, pending.ID, now); !errors.Is(err, admin.ErrSessionNotFound) {
		t.Fatalf("pending session marked: %v, want ErrSessionNotFound", err)
	}
	got, _ = repo.GetSessionByTokenHash(ctx, pending.TokenHash)
	if got.StepUpAt != nil {
		t.Fatal("a pending session must never carry a step-up time")
	}
}

// A step-up mark is spent by one fresh action: consuming clears it, a second
// consume finds nothing, and a mark older than the cut-off is not honored.
// Requires DATABASE_URL.
func TestAdminConsoleConsumeSessionFreshStepUp_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set")
	}
	raw, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	if err := raw.Ping(); err != nil {
		testdb.Skipf(t, "cannot reach DATABASE_URL: %v", err)
	}
	ctx := context.Background()
	repo := NewAdminConsoleRepository(&DB{DB: raw})

	adminID := uuid.NewString()
	if _, err := raw.ExecContext(ctx, `INSERT INTO admin_users (id, email, name, role) VALUES ($1, $2, 'Consume IT', 'super_admin')`,
		adminID, "consume-"+adminID[:8]+"@example.com"); err != nil {
		t.Fatalf("seed admin: %v", err)
	}
	t.Cleanup(func() {
		_, _ = raw.ExecContext(ctx, `DELETE FROM admin_sessions WHERE admin_id = $1`, adminID)
		_, _ = raw.ExecContext(ctx, `DELETE FROM admin_users WHERE id = $1`, adminID)
	})
	aid, _ := shared.IDFromString(adminID)
	now := time.Now().UTC().Truncate(time.Microsecond)
	s := &admin.Session{ID: shared.NewID(), AdminID: aid, TokenHash: uuid.NewString(), MFAVerified: true,
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastSeenAt: now, AuthMethod: admin.AuthMethodPassword}
	if err := repo.CreateSession(ctx, s); err != nil {
		t.Fatal(err)
	}

	const action = "webauthn.register"
	cut := now.Add(-time.Minute)
	spend := func(a string) bool {
		t.Helper()
		ok, _, err := repo.ConsumeSessionFreshStepUp(ctx, s.ID, a, "", cut)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	// The step-up window is not a fresh confirmation.
	if err := repo.MarkSessionStepUp(ctx, s.ID, now); err != nil {
		t.Fatal(err)
	}
	if spend(action) {
		t.Fatal("the step-up window and a fresh confirmation are two records")
	}
	if err := repo.MarkSessionFreshStepUp(ctx, s.ID, action, "", now.Add(-2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if spend(action) {
		t.Fatal("a mark older than the cut-off was honored")
	}
	if err := repo.MarkSessionFreshStepUp(ctx, s.ID, action, "", now); err != nil {
		t.Fatal(err)
	}
	if spend("recovery_codes.generate") {
		t.Fatal("a confirmation belongs to the action it names")
	}
	if !spend(action) || spend(action) {
		t.Fatal("a fresh confirmation must pay for its action exactly once")
	}
	got, _ := repo.GetSessionByTokenHash(ctx, s.TokenHash)
	if got.StepUpAt == nil {
		t.Fatal("spending a fresh confirmation must leave the window alone")
	}
	pending := &admin.Session{ID: shared.NewID(), AdminID: aid, TokenHash: uuid.NewString(),
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastSeenAt: now, AuthMethod: admin.AuthMethodPassword}
	if err := repo.CreateSession(ctx, pending); err != nil {
		t.Fatal(err)
	}
	if err := repo.MarkSessionFreshStepUp(ctx, pending.ID, action, "", now); !errors.Is(err, admin.ErrSessionNotFound) {
		t.Fatalf("a pending session was marked: %v", err)
	}
}

// A verified session stores and clears its elevation; a pending session never
// holds one. Requires DATABASE_URL.
func TestAdminConsoleSessionElevation_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set")
	}
	raw, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	if err := raw.Ping(); err != nil {
		testdb.Skipf(t, "cannot reach DATABASE_URL: %v", err)
	}
	ctx := context.Background()
	repo := NewAdminConsoleRepository(&DB{DB: raw})
	adminID := uuid.NewString()
	if _, err := raw.ExecContext(ctx, `INSERT INTO admin_users (id, email, name, role) VALUES ($1, $2, 'Elevation IT', 'super_admin')`,
		adminID, "elev-"+adminID[:8]+"@example.com"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = raw.ExecContext(ctx, `DELETE FROM admin_sessions WHERE admin_id = $1`, adminID)
		_, _ = raw.ExecContext(ctx, `DELETE FROM admin_users WHERE id = $1`, adminID)
	})
	aid, _ := shared.IDFromString(adminID)
	now := time.Now().UTC().Truncate(time.Microsecond)
	mk := func(verified bool) *admin.Session {
		s := &admin.Session{ID: shared.NewID(), AdminID: aid, TokenHash: uuid.NewString(), MFAVerified: verified,
			CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastSeenAt: now, AuthMethod: admin.AuthMethodPassword}
		if err := repo.CreateSession(ctx, s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := mk(true)
	until := now.Add(30 * time.Minute)
	if err := repo.SetSessionElevation(ctx, s.ID, admin.AdminRoleOpsAdmin, &until, "Support case 4411", nil); err != nil {
		t.Fatal(err)
	}
	got, _ := repo.GetSessionByTokenHash(ctx, s.TokenHash)
	if got.ElevatedRole != admin.AdminRoleOpsAdmin || got.ElevatedUntil == nil || !got.ElevatedUntil.Equal(until) || got.ActingRole(now) != admin.AdminRoleOpsAdmin {
		t.Fatalf("elevated: %+v", got)
	}
	if err := repo.SetSessionElevation(ctx, s.ID, "", nil, "", nil); err != nil {
		t.Fatal(err)
	}
	got, _ = repo.GetSessionByTokenHash(ctx, s.TokenHash)
	if got.ElevatedRole != "" || got.ElevatedUntil != nil || got.ActingRole(now) != admin.AdminRoleReadonly {
		t.Fatalf("ended: %+v", got)
	}
	p := mk(false)
	if err := repo.SetSessionElevation(ctx, p.ID, admin.AdminRoleSuperAdmin, &until, "x", nil); !errors.Is(err, admin.ErrSessionNotFound) {
		t.Fatalf("pending session elevated: %v", err)
	}
}

// A confirmation stored with an elevation pays for its action on its target
// only, once, also when spends arrive together; a later confirmation or a
// change of the elevation removes it.
func TestConsumeFreshStepUpTarget_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set")
	}
	raw, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	if err := raw.PingContext(context.Background()); err != nil {
		testdb.Skipf(t, "cannot reach DATABASE_URL: %v", err)
	}
	ctx := context.Background()
	repo := NewAdminConsoleRepository(&DB{DB: raw})
	adminID := uuid.NewString()
	if _, err := raw.ExecContext(ctx, `INSERT INTO admin_users (id, email, name, role) VALUES ($1, $2, 'Confirm IT', 'super_admin')`,
		adminID, "confirm-"+adminID[:8]+"@example.com"); err != nil {
		t.Fatalf("seed admin: %v", err)
	}
	t.Cleanup(func() {
		_, _ = raw.ExecContext(ctx, `DELETE FROM admin_sessions WHERE admin_id = $1`, adminID)
		_, _ = raw.ExecContext(ctx, `DELETE FROM admin_users WHERE id = $1`, adminID)
	})
	aid, _ := shared.IDFromString(adminID)
	now := time.Now().UTC().Truncate(time.Microsecond)
	s := &admin.Session{ID: shared.NewID(), AdminID: aid, TokenHash: uuid.NewString(), MFAVerified: true,
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastSeenAt: now, AuthMethod: admin.AuthMethodPassword}
	if err := repo.CreateSession(ctx, s); err != nil {
		t.Fatalf("create session: %v", err)
	}
	const action = "organization.suspend"
	target := uuid.NewString()
	const nonceHash = "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"
	bound := admin.BoundStepUpTarget(target, nonceHash)
	until := now.Add(30 * time.Minute)
	grant := func() {
		t.Helper()
		if err := repo.SetSessionElevation(ctx, s.ID, admin.AdminRoleSuperAdmin, &until, "Support case 4411",
			&admin.StepUpConfirmation{Action: action, Target: target, NonceHash: nonceHash, At: now}); err != nil {
			t.Fatalf("elevate: %v", err)
		}
	}
	spend := func(a, tgt string) bool {
		t.Helper()
		ok, _, err := repo.ConsumeSessionFreshStepUp(ctx, s.ID, a, tgt, now.Add(-time.Minute))
		if err != nil {
			t.Fatalf("consume: %v", err)
		}
		return ok
	}

	// A server of the release before compares neither target nor value: its
	// statement must find nothing to spend.
	grant()
	res, err := raw.ExecContext(ctx, `UPDATE admin_sessions SET fresh_step_up_at = NULL, fresh_step_up_action = NULL
		  WHERE id = $1 AND mfa_verified AND fresh_step_up_action = $2 AND fresh_step_up_at >= $3`,
		s.ID.String(), action, now.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 0 {
		t.Fatal("an older server spends an unlock's confirmation")
	}

	grant()
	if spend("organization.unsuspend", bound) || spend(action, admin.BoundStepUpTarget(uuid.NewString(), nonceHash)) || spend(action, "") || spend(action, target) {
		t.Fatal("spent for another action or target")
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, _, err := repo.ConsumeSessionFreshStepUp(ctx, s.ID, action, bound, now.Add(-time.Minute))
			if err != nil {
				t.Error(err)
			}
			if ok {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := wins.Load(); got != 1 {
		t.Fatalf("parallel spends: %d won, want 1", got)
	}

	grant()
	if err := repo.MarkSessionStepUp(ctx, s.ID, now); err != nil {
		t.Fatal(err)
	}
	if spend(action, bound) {
		t.Fatal("a later confirmation must remove the one bound to a target")
	}
	grant()
	if err := repo.SetSessionElevation(ctx, s.ID, "", nil, "", nil); err != nil {
		t.Fatal(err)
	}
	if spend(action, bound) {
		t.Fatal("ending the elevation must remove the confirmation")
	}
	// A security-key confirmation names no target; it replaces a bound one
	// and survives the window opening, as before.
	grant()
	if err := repo.MarkSessionFreshStepUp(ctx, s.ID, action, "", now); err != nil {
		t.Fatal(err)
	}
	if err := repo.MarkSessionStepUp(ctx, s.ID, now); err != nil {
		t.Fatal(err)
	}
	if !spend(action, uuid.NewString()) {
		t.Fatal("a security-key confirmation was lost")
	}
	// An unlock's own confirmation must say what it confirms: one that names
	// nothing, as an older server stores it, pays for no unlock.
	if err := repo.MarkSessionFreshStepUp(ctx, s.ID, admin.ElevateAction, "", now); err != nil {
		t.Fatal(err)
	}
	if spend(admin.ElevateAction, admin.UnlockProofTarget(nil)) {
		t.Fatal("an unlock confirmation that names nothing was spent")
	}
	if err := repo.MarkSessionFreshStepUp(ctx, s.ID, admin.ElevateAction, admin.UnlockProofTarget(nil), now); err != nil {
		t.Fatal(err)
	}
	if spend(admin.ElevateAction, "") || !spend(admin.ElevateAction, admin.UnlockProofTarget(nil)) {
		t.Fatal("a plain unlock's confirmation must pay for a plain unlock only")
	}
}
