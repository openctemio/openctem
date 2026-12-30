package auth

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/entitlement"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/limits"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/domain/useridentity"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// seats is an organization with or without a free seat.
type seats struct{ full bool }

func (s *seats) Check(_ context.Context, _ shared.ID, key limits.Key, _ int) error {
	if s.full && key == limits.Seats {
		return &limits.ErrLimitReached{Key: key, Limit: 1, Used: 1}
	}
	return nil
}
func (*seats) Headroom(context.Context, shared.ID, limits.Key) (int, error) {
	return limits.Unlimited, nil
}
func (*seats) RecordRefusals(limits.Key, int) {}

// sameMoment is the organization's real limits, where a number of people are
// told that a seat is free before any of them takes it.
type sameMoment struct {
	*entitlement.Service
	first atomic.Int32
	told  sync.WaitGroup
}

func (l *sameMoment) Check(ctx context.Context, tenantID shared.ID, key limits.Key, delta int) error {
	err := l.Service.Check(ctx, tenantID, key, delta)
	if l.first.Add(-1) >= 0 {
		l.told.Done()
		l.told.Wait()
	}
	return err
}

// Against the real tables: no free seat leaves no account and no link, the
// same person gets in once a seat is free, a link that is taken leaves no
// account either, and two first sign-ins at once make one of everything.
func TestFederatedAdmission_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	sqlDB, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() }) // after the clean-up below
	ctx := context.Background()
	if err := sqlDB.PingContext(ctx); err != nil {
		t.Skipf("cannot reach test DB: %v", err)
	}
	db := &postgres.DB{DB: sqlDB}
	users, identities, tenants := postgres.NewUserRepository(db), postgres.NewUserIdentityRepository(db), postgres.NewTenantRepository(db)
	room := &seats{}
	tenants.SetLimits(room)
	cfg := config.AuthConfig{JWTSecret: "test-secret-test-secret-test-secret!", AccessTokenDuration: time.Minute,
		RefreshTokenDuration: time.Hour, SessionDuration: time.Hour}
	sso := NewSSOService(nil, tenants, users, postgres.NewSessionRepository(sqlDB), postgres.NewRefreshTokenRepository(sqlDB),
		nil, cfg, logger.NewNop())
	sso.SetIdentityRepo(identities)
	sso.SetTenantMemberRepo(tenants)
	sso.SetDomainVerifier(anyDomainVerified{})
	sso.SetOrganizationSignInStore(users)

	suffix := uniqueSuffix()
	mail := func(local string) string { return local + "-" + suffix + "@corp.example" }
	exec := func(q string, args ...any) {
		if _, err := sqlDB.ExecContext(ctx, q, args...); err != nil {
			t.Errorf("clean up: %v", err)
		}
	}
	owner, err := userdom.NewProvisionedLocalUser(mail("owner"), "Owner")
	if err != nil {
		t.Fatal(err)
	}
	if err := users.Create(ctx, owner); err != nil {
		t.Fatal(err)
	}
	org, err := tenantdom.NewTenant("Admission", "admission-"+suffix[24:], owner.ID().String())
	if err != nil {
		t.Fatal(err)
	}
	m, _ := tenantdom.NewOwnerMembership(owner.ID(), org.ID())
	if err := tenants.CreateWithOwner(ctx, org, m); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		like := "%-" + suffix + "@corp.example"
		exec(`UPDATE users SET sso_tenant_id = NULL WHERE sso_tenant_id = $1`, org.ID().String())
		exec(`DELETE FROM user_identities WHERE scope_tenant_id = $1`, org.ID().String())
		exec(`DELETE FROM refresh_tokens WHERE user_id IN (SELECT id FROM users WHERE email LIKE $1)`, like)
		exec(`DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE email LIKE $1)`, like)
		exec(`DELETE FROM tenant_members WHERE tenant_id = $1`, org.ID().String())
		exec(`DELETE FROM tenant_limits WHERE tenant_id = $1`, org.ID().String())
		exec(`DELETE FROM tenants WHERE id = $1`, org.ID().String())
		exec(`DELETE FROM users WHERE email LIKE $1`, like)
	})

	id := org.ID()
	login := func(email, subject string) error {
		_, err := sso.completeFederatedLogin(ctx, org, email, "Name", "viewer", true, federatedBinding{},
			useridentity.Key{Issuer: "https://idp.corp.example/saml", Subject: subject, ScopeTenantID: &id}, "")
		return err
	}
	stored := func(email string) [3]int {
		t.Helper()
		var n [3]int
		if err := sqlDB.QueryRowContext(ctx, `
			SELECT (SELECT COUNT(*) FROM users WHERE email = $1),
			       (SELECT COUNT(*) FROM user_identities i JOIN users u ON u.id = i.user_id WHERE u.email = $1),
			       (SELECT COUNT(*) FROM tenant_members m JOIN users u ON u.id = m.user_id WHERE u.email = $1 AND m.tenant_id = $2)`,
			email, id.String()).Scan(&n[0], &n[1], &n[2]); err != nil {
			t.Fatal(err)
		}
		return n
	}

	room.full = true
	var lim *limits.ErrLimitReached
	if err := login(mail("late"), "nid-late"); !errors.As(err, &lim) {
		t.Fatalf("no free seat: got %v", err)
	}
	if got := stored(mail("late")); got != [3]int{} {
		t.Fatalf("no free seat left account, link, membership: %v", got)
	}
	room.full = false
	if err := login(mail("late"), "nid-late"); err != nil {
		t.Fatalf("a seat became free: %v", err)
	}
	if got := stored(mail("late")); got != [3]int{1, 1, 1} {
		t.Fatalf("admitted: account, link, membership = %v", got)
	}

	// The link is taken: the account and the membership are rolled back.
	taken, _ := userdom.New(mail("taken"), "Taken")
	ident, _ := useridentity.New(taken.ID(), useridentity.Key{Issuer: "https://idp.corp.example/saml", Subject: "nid-late", ScopeTenantID: &id})
	ms, _ := tenantdom.NewMembership(taken.ID(), id, tenantdom.RoleViewer, nil)
	if err := storeAdmission(ctx, tenants, taken, ident, ms); !errors.Is(err, useridentity.ErrConflict) {
		t.Fatalf("a taken link: got %v", err)
	}
	if got := stored(mail("taken")); got != [3]int{} {
		t.Fatalf("a taken link left account, link, membership: %v", got)
	}

	// The account cannot be stored (its address is taken), or the membership
	// cannot (no such organization): neither part of the others is left.
	for name, c := range map[string]struct {
		email   string
		org     shared.ID
		refused func(error) bool
	}{
		"account refused": {mail("late"), id, func(err error) bool { return errors.Is(err, shared.ErrAlreadyExists) }},
		// The last write refuses, after the account and the link.
		"membership refused": {mail("nowhere"), shared.NewID(), func(err error) bool {
			var pqErr *pq.Error
			return errors.As(err, &pqErr) && pqErr.Constraint == "tenant_members_tenant_id_fkey"
		}},
	} {
		u, _ := userdom.New(c.email, "New")
		link, _ := useridentity.New(u.ID(), useridentity.Key{Issuer: "https://idp.corp.example/saml", Subject: "nid-" + c.email, ScopeTenantID: &id})
		m, _ := tenantdom.NewMembership(u.ID(), c.org, tenantdom.RoleViewer, nil)
		if err := storeAdmission(ctx, tenants, u, link, m); !c.refused(err) {
			t.Fatalf("%s: got %v", name, err)
		}
		var left int
		if err := sqlDB.QueryRowContext(ctx, `
			SELECT (SELECT COUNT(*) FROM users WHERE id = $1) + (SELECT COUNT(*) FROM user_identities WHERE user_id = $1)
			     + (SELECT COUNT(*) FROM tenant_members WHERE user_id = $1)`, u.ID().String()).Scan(&left); err != nil {
			t.Fatal(err)
		}
		if left != 0 {
			t.Errorf("%s: %d of account, link and membership left", name, left)
		}
	}

	// Two first sign-ins of the same person at once.
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = login(mail("twice"), "nid-twice") }()
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatalf("first sign-ins at once: %v", err)
	}
	if got := stored(mail("twice")); got != [3]int{1, 1, 1} {
		t.Fatalf("first sign-ins at once: account, link, membership = %v", got)
	}

	// Different new people at once, one free seat, and all of them were told
	// that it is free: one gets in, the others leave nothing.
	var members int
	if err := sqlDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM tenant_members WHERE tenant_id = $1`, id.String()).Scan(&members); err != nil {
		t.Fatal(err)
	}
	limitStore := postgres.NewLimitsRepository(db)
	if err := limitStore.SetLimit(ctx, limits.Limit{TenantID: id, Key: limits.Seats, Value: members + 1,
		Origin: limits.OriginOperator, Reason: "test", SetAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	people := []string{"seat-a", "seat-b", "seat-c", "seat-d"}
	last := &sameMoment{Service: entitlement.NewService(limitStore, nil, logger.NewNop())}
	last.first.Store(int32(len(people)))
	last.told.Add(len(people))
	tenants.SetLimits(last)
	errs = make([]error, len(people))
	for i, p := range people {
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = login(mail(p), "nid-"+p) }()
	}
	wg.Wait()
	in := 0
	for i, p := range people {
		want := [3]int{}
		if errs[i] == nil {
			in, want = in+1, [3]int{1, 1, 1}
		} else if !errors.As(errs[i], &lim) || lim.Unavailable {
			t.Errorf("%s: got %v, want no free seat", p, errs[i])
		}
		if got := stored(mail(p)); got != want {
			t.Errorf("%s (answer %v): account, link, membership = %v, want %v", p, errs[i], got, want)
		}
	}
	if in != 1 {
		t.Errorf("%d people got the last seat, want 1", in)
	}
}
