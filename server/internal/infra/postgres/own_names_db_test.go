package postgres

import (
	"context"
	"slices"
	"testing"
	"time"
)

// Which names in a line of code are the organization's own. Skipped unless
// DATABASE_URL names a migrated test database.
func TestOwnNames(t *testing.T) {
	db := openRoleRaceDB(t)
	ctx := context.Background()
	mine, other := seedTenant(ctx, t, db), seedTenant(ctx, t, db)
	fx := &domainFixture{db: db, repo: NewAssetDomainMembershipRepository(db), tenant: mine, other: other, byTitle: map[string]string{}}
	fx.asset(t, mine, "subdomain", "pay.globex-own.com", `{}`, "")
	fx.asset(t, mine, "host", "vault9", `{}`, "")
	fx.asset(t, other, "domain", "initech-other.com", `{}`, "")
	repo := NewOwnNamesRepository(db)
	names := []string{"pay.globex-own.com", "globex-own.com", "vault9", "initech-other.com", "query.name", "com"}

	if _, known, err := repo.OwnNames(ctx, mine, names); err != nil || known {
		t.Fatalf("known while the domains are still worked out: %v %v", known, err)
	}
	for range 50 {
		var left int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM asset_domain_queue WHERE tenant_id IN ($1, $2)`, mine.String(), other.String()).Scan(&left); err != nil {
			t.Fatal(err)
		}
		if left == 0 {
			break
		}
		if _, err := fx.repo.ProcessQueue(ctx, 500, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	own, known, err := repo.OwnNames(ctx, mine, names)
	slices.Sort(own)
	if err != nil || !known || !slices.Equal(own, []string{"globex-own.com", "pay.globex-own.com", "vault9"}) {
		t.Fatalf("own %v, known %v, %v", own, known, err)
	}
	if own, _, err = repo.OwnNames(ctx, other, names); err != nil || !slices.Equal(own, []string{"initech-other.com"}) {
		t.Fatalf("the other organization: %v %v", own, err)
	}

	var user string
	if err := db.QueryRowContext(ctx, `INSERT INTO users (email, name) VALUES ('jo.doe@mail.hooli-own.com', 'Jo') RETURNING id::text`).Scan(&user); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, user) })
	if _, err := db.ExecContext(ctx, `INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'member')`, user, mine.String()); err != nil {
		t.Fatal(err)
	}
	people := []string{"jo.doe", "hooli-own.com", "query.name"}
	if own, _, err = repo.OwnNames(ctx, mine, people); err != nil || !slices.Equal(own, people[:2]) {
		t.Fatalf("members: %v %v", own, err)
	}
	if own, _, err = repo.OwnNames(ctx, other, people); err != nil || len(own) != 0 {
		t.Fatalf("members of another organization: %v %v", own, err)
	}
}
