package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/limits"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// Invitation lifecycle against the database (RFC-095 §5): a revoked
// invitation keeps its row (the daily limit counts what was sent) but its
// token, pending listing and resend stop working; acceptance is single use;
// an inviter is capped per hour; the send history round-trips; and nothing
// crosses organizations.
func TestInvitationLifecycle_DB(t *testing.T) {
	db := openRoleRaceDB(t)
	ctx := context.Background()
	repo := NewTenantRepository(db)
	tenantA, tenantB := seedTenant(ctx, t, db), seedTenant(ctx, t, db)
	inviter := seedUser(ctx, t, db)
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM tenant_invitations WHERE invited_by = $1`, inviter.String())
	})

	newInv := func(tid shared.ID, email string) *tenant.Invitation {
		t.Helper()
		inv, err := tenant.NewInvitation(tid, email, tenant.RoleMember, inviter, []string{"00000000-0000-0000-0000-000000000003"})
		if err != nil {
			t.Fatal(err)
		}
		if err := inv.SetInviteeInfo(tenant.InviteeInfo{Kind: tenant.MemberKindExternal, Privileged: true}); err != nil {
			t.Fatal(err)
		}
		if err := repo.CreateInvitation(ctx, inv); err != nil {
			t.Fatalf("create: %v", err)
		}
		return inv
	}

	inv := newInv(tenantA, "life-"+shared.NewID().String()[24:]+"@gmail.com")
	got, err := repo.GetInvitationByToken(ctx, inv.Token())
	if err != nil {
		t.Fatal(err)
	}
	if info := got.InviteeInfo(); info.Kind != tenant.MemberKindExternal || !info.Privileged || got.ResendCount() != 0 {
		t.Fatalf("round trip: %+v resends=%d", info, got.ResendCount())
	}

	// Resend history persists.
	if err := got.MarkResent(time.Now().Add(tenant.ResendCooldown)); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpdateInvitation(ctx, got); err != nil {
		t.Fatal(err)
	}
	again, _ := repo.GetInvitationByID(ctx, tenantA, inv.ID())
	if again.ResendCount() != 1 {
		t.Fatalf("resend count = %d", again.ResendCount())
	}

	// Another organization neither reads nor revokes it.
	if _, err := repo.GetInvitationByID(ctx, tenantB, inv.ID()); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("tenant B reads A's invitation: %v", err)
	}
	if err := repo.DeleteInvitation(ctx, tenantB, inv.ID()); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("tenant B revokes A's invitation: %v", err)
	}

	// Revoke: the row stays, the token, by-id lookup and pending list stop.
	if err := repo.DeleteInvitation(ctx, tenantA, inv.ID()); err != nil {
		t.Fatal(err)
	}
	var rows int
	_ = db.QueryRowContext(ctx, `SELECT count(*) FROM tenant_invitations WHERE id = $1 AND revoked_at IS NOT NULL`, inv.ID().String()).Scan(&rows)
	if rows != 1 {
		t.Fatal("the revoked invitation was deleted instead of kept")
	}
	if _, err := repo.GetInvitationByToken(ctx, inv.Token()); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("a revoked token still resolves: %v", err)
	}
	if _, err := repo.GetPendingInvitationByEmail(ctx, tenantA, inv.Email()); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("a revoked invitation is still pending: %v", err)
	}
	if err := repo.DeleteInvitation(ctx, tenantA, inv.ID()); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("revoking twice: %v", err)
	}

	// Single use: accepting an already accepted invitation updates nothing.
	inv2 := newInv(tenantA, "once-"+shared.NewID().String()[24:]+"@gmail.com")
	if err := inv2.Accept(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE tenant_invitations SET accepted_at = now() WHERE id = $1`, inv2.ID().String()); err != nil {
		t.Fatal(err)
	}
	m, _ := tenant.NewMembership(seedUser(ctx, t, db), tenantA, tenant.RoleMember, &inviter)
	if err := repo.AcceptInvitationTx(ctx, inv2, m); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("second acceptance: %v, want not found", err)
	}

	// Per-inviter hourly cap.
	if _, err := db.ExecContext(ctx, `
		INSERT INTO tenant_invitations (tenant_id, email, role, token, invited_by, expires_at)
		SELECT $1, 'bulk-' || g || '-' || $3 || '@example.com', 'member', 'bulk-' || g || '-' || $3, $2, now() + interval '7 days'
		FROM generate_series(1, $4) g`, tenantA.String(), inviter.String(), shared.NewID().String()[24:], tenant.InvitationsPerInviterPerHour); err != nil {
		t.Fatal(err)
	}
	over, _ := tenant.NewInvitation(tenantA, "over@example.com", tenant.RoleMember, inviter, []string{"00000000-0000-0000-0000-000000000003"})
	if err := repo.CreateInvitation(ctx, over); !errors.Is(err, tenant.ErrInvitationRateLimited) {
		t.Errorf("over the hourly cap: %v", err)
	}
}

// Concurrency (RFC-095 §5): of parallel resends of one invitation exactly one
// is stored (one mail), and parallel creations never pass the hourly cap.
func TestInvitationLifecycle_DBConcurrency(t *testing.T) {
	db := openRoleRaceDB(t)
	ctx := context.Background()
	repo := NewTenantRepository(db)
	tid := seedTenant(ctx, t, db)
	inviter := seedUser(ctx, t, db)
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM tenant_invitations WHERE invited_by = $1`, inviter.String())
	})
	roleIDs := []string{"00000000-0000-0000-0000-000000000003"}

	inv, _ := tenant.NewInvitation(tid, "race-"+shared.NewID().String()[24:]+"@example.com", tenant.RoleMember, inviter, roleIDs)
	if err := repo.CreateInvitation(ctx, inv); err != nil {
		t.Fatal(err)
	}
	const n = 8
	results := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			got, err := repo.GetInvitationByID(ctx, tid, inv.ID())
			if err == nil {
				err = got.MarkResent(time.Now().Add(tenant.ResendCooldown))
			}
			if err == nil {
				err = repo.UpdateInvitation(ctx, got)
			}
			results <- err
		}()
	}
	ok := 0
	for i := 0; i < n; i++ {
		if err := <-results; err == nil {
			ok++
		} else if !errors.Is(err, tenant.ErrInvitationResendTooSoon) {
			t.Errorf("resend: %v", err)
		}
	}
	final, _ := repo.GetInvitationByID(ctx, tid, inv.ID())
	if final.ResendCount() != ok || ok < 1 {
		t.Fatalf("%d resends stored, count %d: concurrent resends must store as many as succeeded", ok, final.ResendCount())
	}

	// Fill up to one below the hourly cap, then race several creations.
	if _, err := db.ExecContext(ctx, `
		INSERT INTO tenant_invitations (tenant_id, email, role, token, invited_by, expires_at)
		SELECT $1, 'cap-' || g || '-' || $3 || '@example.com', 'member', 'cap-' || g || '-' || $3, $2, now() + interval '7 days'
		FROM generate_series(1, $4) g`, tid.String(), inviter.String(), shared.NewID().String()[24:], tenant.InvitationsPerInviterPerHour-2); err != nil {
		t.Fatal(err)
	}
	created := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			x, _ := tenant.NewInvitation(tid, "par-"+shared.NewID().String()[24:]+"@example.com", tenant.RoleMember, inviter, roleIDs)
			created <- repo.CreateInvitation(ctx, x)
		}()
	}
	for i := 0; i < n; i++ {
		if err := <-created; err != nil && !errors.Is(err, tenant.ErrInvitationRateLimited) {
			t.Errorf("create: %v", err)
		}
	}
	var total int
	_ = db.QueryRowContext(ctx, `SELECT count(*) FROM tenant_invitations WHERE invited_by = $1 AND created_at > now() - interval '1 hour'`, inviter.String()).Scan(&total)
	if total != tenant.InvitationsPerInviterPerHour {
		t.Fatalf("%d invitations in the hour, want exactly the cap %d", total, tenant.InvitationsPerInviterPerHour)
	}
}

// The organization's open invitations are capped whoever sends them; closed
// ones (accepted, revoked, expired) and other organizations' do not count.
func TestInvitationOpenCap_DB(t *testing.T) {
	db := openRoleRaceDB(t)
	ctx := context.Background()
	repo := NewTenantRepository(db)
	full, other := seedTenant(ctx, t, db), seedTenant(ctx, t, db)
	earlier, inviter := seedUser(ctx, t, db), seedUser(ctx, t, db)
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM tenant_invitations WHERE invited_by IN ($1, $2)`, earlier.String(), inviter.String())
	})
	seed := func(n int, state string) {
		t.Helper()
		tag := shared.NewID().String()[24:]
		if _, err := db.ExecContext(ctx, `
			INSERT INTO tenant_invitations (tenant_id, email, role, token, invited_by, created_at, expires_at, accepted_at, revoked_at)
			SELECT $1, 'cap-' || g || '-' || $3 || '@example.com', 'member', 'cap-' || g || '-' || $3, $2, now() - interval '2 days',
			       CASE WHEN $5 = 'expired' THEN now() - interval '1 day' ELSE now() + interval '5 days' END,
			       CASE WHEN $5 = 'accepted' THEN now() END, CASE WHEN $5 = 'revoked' THEN now() END
			FROM generate_series(1, $4::int) g`, full.String(), earlier.String(), tag, n, state); err != nil {
			t.Fatal(err)
		}
	}
	invite := func(tid shared.ID) error {
		inv, err := tenant.NewInvitation(tid, "cap-"+shared.NewID().String()[24:]+"@example.com", tenant.RoleMember, inviter,
			[]string{"00000000-0000-0000-0000-000000000003"})
		if err != nil {
			t.Fatal(err)
		}
		return repo.CreateInvitation(ctx, inv)
	}
	for _, closed := range []string{"accepted", "revoked", "expired"} {
		seed(20, closed)
	}
	seed(tenant.MaxOpenInvitations-1, "open")
	if err := invite(full); err != nil {
		t.Fatalf("the last invitation under the cap: %v", err)
	}
	if err := invite(full); !errors.Is(err, tenant.ErrTooManyOpenInvitations) {
		t.Fatalf("over the cap: %v", err)
	}
	if err := invite(other); err != nil {
		t.Fatalf("another organization: %v", err)
	}
}

// valueChecker admits every addition and answers one stored limit.
type valueChecker struct {
	refusingChecker
	value int
	err   error
}

func (c *valueChecker) Limit(context.Context, shared.ID, limits.Key) (int, error) {
	return c.value, c.err
}

// A platform administrator's limit replaces the default; one that cannot be
// read refuses.
func TestInvitationOpenCap_OrganizationLimit_DB(t *testing.T) {
	db := openRoleRaceDB(t)
	ctx := context.Background()
	tid, inviter := seedTenant(ctx, t, db), seedUser(ctx, t, db)
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM tenant_invitations WHERE invited_by = $1`, inviter.String())
	})
	repo := NewTenantRepository(db)
	invite := func(c limits.Checker) error {
		repo.SetLimits(c)
		inv, err := tenant.NewInvitation(tid, "lim-"+shared.NewID().String()[24:]+"@example.com", tenant.RoleMember, inviter,
			[]string{"00000000-0000-0000-0000-000000000003"})
		if err != nil {
			t.Fatal(err)
		}
		return repo.CreateInvitation(ctx, inv)
	}
	if err := invite(&valueChecker{value: 1}); err != nil {
		t.Fatalf("under a limit of 1: %v", err)
	}
	var full *tenant.OpenInvitationsError
	if err := invite(&valueChecker{value: 1}); !errors.As(err, &full) || full.Open != 1 || full.Limit != 1 {
		t.Fatalf("at a limit of 1: %v", err)
	}
	if err := invite(&valueChecker{value: limits.Unlimited}); err != nil {
		t.Fatalf("no limit set, the default applies: %v", err)
	}
	var lim *limits.ErrLimitReached
	if err := invite(&valueChecker{err: errors.New("db down")}); !errors.As(err, &lim) || !lim.Unavailable {
		t.Fatalf("unreadable limit: %v", err)
	}

	// Two are open now. An organization over its limit keeps them: one is
	// still accepted, and a new one is refused.
	open, err := repo.ListPendingInvitationsByTenant(ctx, tid)
	if err != nil || len(open) != 2 {
		t.Fatalf("open invitations: %d %v, want 2", len(open), err)
	}
	if err := invite(&valueChecker{value: 1}); !errors.As(err, &full) || full.Open != 2 {
		t.Fatalf("over the limit: %v", err)
	}
	repo.SetLimits(&valueChecker{value: 1})
	if err := open[0].Accept(); err != nil {
		t.Fatal(err)
	}
	m, err := tenant.NewMembership(seedUser(ctx, t, db), tid, tenant.RoleMember, &inviter)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.AcceptInvitationTx(ctx, open[0], m); err != nil {
		t.Fatalf("accept an invitation sent before the limit: %v", err)
	}

	// One is open: of ten sent at the same moment only two fit a limit of 3.
	repo.SetLimits(&valueChecker{value: 3})
	results := make(chan error, 10)
	for range 10 {
		go func() {
			inv, err := tenant.NewInvitation(tid, "par-"+shared.NewID().String()+"@example.com", tenant.RoleMember, inviter,
				[]string{"00000000-0000-0000-0000-000000000003"})
			if err == nil {
				err = repo.CreateInvitation(ctx, inv)
			}
			results <- err
		}()
	}
	created := 0
	for range 10 {
		switch err := <-results; {
		case err == nil:
			created++
		case !errors.Is(err, tenant.ErrTooManyOpenInvitations):
			t.Errorf("sent together: %v", err)
		}
	}
	if created != 2 {
		t.Fatalf("%d of 10 sent together were created, want 2", created)
	}
}
