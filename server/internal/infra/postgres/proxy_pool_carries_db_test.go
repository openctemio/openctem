package postgres

// docs/specs/proxy-pool-destination.md: where a pool leads after the update,
// and the record that an organization has had a pool.

import (
	"context"
	"database/sql"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/proxypool"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const carriesDir = "../../../migrations"

func carriesExec(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(), q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func carriesCount(t *testing.T, db *sql.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

func carriesTenant(t *testing.T, db *sql.DB) string {
	t.Helper()
	id := shared.NewID().String()
	carriesExec(t, db, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, id, "carries-"+id)
	return id
}

func carriesPool(t *testing.T, db *sql.DB, tenant, name string) string {
	t.Helper()
	id := shared.NewID().String()
	carriesExec(t, db, `INSERT INTO proxy_pools (id, tenant_id, name) VALUES ($1, $2, $3)`, id, tenant, name)
	return id
}

// Pools named for a sensor keep carrying every target, the others carry
// public targets; nobody has answered for either. Organizations that have or
// had a pool are remembered, others are not.
func TestProxyPoolCarriesMigration_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "proxy_pool_carries", carriesDir)
	v := testdb.MigrationVersion(t, carriesDir, "proxy_pool_carries")
	testdb.Migrate(t, db, carriesDir, v, v, true)

	named, plain, gone, never, other := carriesTenant(t, db), carriesTenant(t, db), carriesTenant(t, db), carriesTenant(t, db), carriesTenant(t, db)
	namedPool, idlePool := carriesPool(t, db, named, "a"), carriesPool(t, db, named, "b")
	plainPool := carriesPool(t, db, plain, "a")
	sn := shared.NewID().String()
	carriesExec(t, db, `INSERT INTO sensors (id, tenant_id, name, api_key_hash, api_key_prefix, status, health, execution_mode) VALUES ($1, $2, $3, $3, 'p', 'active', 'unknown', 'daemon')`, sn, named, "carries-"+sn)
	carriesExec(t, db, `INSERT INTO proxy_sensor_assignments (sensor_id, tenant_id, mode, pool_id) VALUES ($1, $2, 'pool', $3)`, sn, named, namedPool)
	// A deleted pool leaves only its audit entries; other entries do not
	// count, and one without an organization does not stop the update.
	for _, e := range []struct {
		tenant any
		action string
	}{{gone, "proxy_pool.deleted"}, {gone, "proxy_pool.created"}, {other, "sensor.created"}, {nil, "proxy_pool.deleted"}} {
		carriesExec(t, db, `INSERT INTO audit_logs (tenant_id, action, resource_type, result, severity, message)
			VALUES ($1, $2, 'proxy_pool', 'success', 'medium', 'x')`, e.tenant, e.action)
	}

	testdb.Migrate(t, db, carriesDir, v, v, false)

	for id, want := range map[string]string{namedPool: "all", idlePool: "public", plainPool: "public"} {
		var got string
		var at sql.NullTime
		if err := db.QueryRowContext(t.Context(), `SELECT carries, carries_set_at FROM proxy_pools WHERE id = $1`, id).Scan(&got, &at); err != nil {
			t.Fatal(err)
		}
		if got != want || at.Valid {
			t.Errorf("pool carries %s (answered %v), want %s and not answered", got, at.Valid, want)
		}
	}
	for tenant, want := range map[string]int{named: 1, plain: 1, gone: 1, never: 0, other: 0} {
		if n := carriesCount(t, db, `SELECT count(*) FROM tenants_with_proxy_pools WHERE tenant_id = $1`, tenant); n != want {
			t.Errorf("organization remembered %d times, want %d", n, want)
		}
	}
	if _, err := db.ExecContext(t.Context(), `UPDATE proxy_pools SET carries = 'internal' WHERE id = $1`, idlePool); err == nil {
		t.Error("the table accepts a value that is neither public nor all")
	}
}

// Whatever writes a pool, the organization is remembered: also a statement
// that does not go through the repository, and also after the pool is gone.
func TestTenantsWithProxyPools_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "tenants_with_proxy_pools", carriesDir)
	tenant := carriesTenant(t, db)
	const q = `SELECT count(*) FROM tenants_with_proxy_pools WHERE tenant_id = $1`
	if n := carriesCount(t, db, q, tenant); n != 0 {
		t.Fatalf("remembered %d before a pool", n)
	}
	// A pool that is not stored leaves nothing behind.
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(t.Context(), `INSERT INTO proxy_pools (id, tenant_id, name) VALUES ($1, $2, 'x')`, shared.NewID().String(), tenant); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if n := carriesCount(t, db, q, tenant); n != 0 {
		t.Fatalf("remembered %d for a pool that was not stored", n)
	}
	carriesPool(t, db, tenant, "a")
	carriesPool(t, db, tenant, "b")
	carriesExec(t, db, `DELETE FROM proxy_pools WHERE tenant_id = $1`, tenant)
	if n := carriesCount(t, db, q, tenant); n != 1 {
		t.Fatalf("remembered %d after the pools are gone, want 1", n)
	}
	carriesExec(t, db, `DELETE FROM tenants WHERE id = $1`, tenant)
	if n := carriesCount(t, db, q, tenant); n != 0 {
		t.Fatalf("%d row left of a deleted organization", n)
	}
}

// The same without chance: both read the pool before either writes.
func TestProxyPools_AnswerSurvivesAnotherChange_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "proxy_pool_answer", carriesDir)
	repo := NewProxyPoolRepository(&DB{DB: db})
	ctx := context.Background()
	tenant := shared.MustIDFromString(carriesTenant(t, db))
	id := shared.MustIDFromString(carriesPool(t, db, tenant.String(), "p"))
	read := func() *proxypool.Pool {
		t.Helper()
		p, err := repo.GetPool(ctx, tenant, id)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	write := func(p *proxypool.Pool, err error) *proxypool.Pool {
		t.Helper()
		if err == nil {
			err = repo.UpdatePool(ctx, p)
		}
		if err != nil {
			t.Fatal(err)
		}
		return read()
	}

	// A new name does not set back the answer given meanwhile.
	name := "renamed"
	first, second := read(), read()
	answered := write(second, second.SetCarries(proxypool.AppliesAll, nil))
	p := write(first, first.Update(&name, nil, nil, nil, nil))
	if p.Name != name || p.Carries != proxypool.AppliesAll || p.CarriesSetAt == nil || p.Revision != answered.Revision {
		t.Fatalf("after an answer and a new name = %+v", p)
	}

	// Two answers from the same page: the later one stands, as a new revision.
	first, second = read(), read()
	afterFirst := write(first, first.SetCarries(proxypool.AppliesPublic, nil))
	p = write(second, second.SetCarries(proxypool.AppliesAll, nil))
	if p.Carries != proxypool.AppliesAll || p.Revision <= afterFirst.Revision {
		t.Fatalf("after two answers = %+v, after the first %+v", p, afterFirst)
	}
}

// Jobs and sensors tell two states of a pool apart by its revision, so a
// change made from an earlier read never stores a revision already used.
func TestProxyPools_RevisionNeverGoesBack_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "proxy_pool_revision", carriesDir)
	repo := NewProxyPoolRepository(&DB{DB: db})
	ctx := context.Background()
	tenant := shared.MustIDFromString(carriesTenant(t, db))
	id := shared.MustIDFromString(carriesPool(t, db, tenant.String(), "p"))
	read := func() *proxypool.Pool {
		t.Helper()
		p, err := repo.GetPool(ctx, tenant, id)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	priority := proxypool.StrategyPriority
	for name, change := range map[string]func(*proxypool.Pool) error{
		"list": func(p *proxypool.Pool) error {
			p.Revision++
			return repo.ReplaceEndpoints(ctx, p, nil)
		},
		"strategy": func(p *proxypool.Pool) error {
			if err := p.Update(nil, nil, &priority, nil, nil); err != nil {
				return err
			}
			return repo.UpdatePool(ctx, p)
		},
	} {
		earlier := read()
		for _, carries := range []string{proxypool.AppliesAll, proxypool.AppliesPublic} {
			p := read()
			if err := p.SetCarries(carries, nil); err != nil {
				t.Fatal(err)
			}
			if err := repo.UpdatePool(ctx, p); err != nil {
				t.Fatal(err)
			}
		}
		answered := read()
		if err := change(earlier); err != nil {
			t.Fatal(err)
		}
		if got := read(); got.Revision <= answered.Revision {
			t.Errorf("%s: revision %d, was %d after the answers", name, got.Revision, answered.Revision)
		}
	}
}

// Two people read the pool, then both change it: each change stores only what
// it sent, so nothing the other one changed is set back.
func TestProxyPools_ChangeStoresOnlyItsFields_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "proxy_pool_fields", carriesDir)
	repo := NewProxyPoolRepository(&DB{DB: db})
	ctx := context.Background()
	tenant := shared.MustIDFromString(carriesTenant(t, db))
	id := shared.MustIDFromString(carriesPool(t, db, tenant.String(), "p"))
	read := func() *proxypool.Pool {
		t.Helper()
		p, err := repo.GetPool(ctx, tenant, id)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	name, text, priority, off, on := "renamed", "why", proxypool.StrategyPriority, false, true
	type change struct {
		name, description, strategy *string
		enabled, isDefault          *bool
	}
	// Each pair is made from the same read; at the end every change is there.
	for _, pair := range [][2]change{
		{{enabled: &off}, {name: &name}},
		{{isDefault: &on}, {description: &text}},
		{{strategy: &priority}, {description: &text}},
	} {
		first, second := read(), read()
		for i, p := range []*proxypool.Pool{first, second} {
			c := pair[i]
			err := p.Update(c.name, c.description, c.strategy, c.enabled, c.isDefault)
			if err == nil {
				err = repo.UpdatePool(ctx, p)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		got := read()
		if c := pair[0]; c.enabled != nil && got.Enabled {
			t.Error("one person switched the pool off, the other renamed it: it is on again")
		} else if c.isDefault != nil && !got.IsDefault {
			t.Error("another change took back the organization default")
		} else if c.strategy != nil && got.Strategy != priority {
			t.Error("another change took back the strategy")
		}
	}
	got := read()
	if got.Name != name || got.Description != text || got.Enabled || !got.IsDefault || got.Strategy != priority {
		t.Errorf("after all changes = %+v", got)
	}
}
