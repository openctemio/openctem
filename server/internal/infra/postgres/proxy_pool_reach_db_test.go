package postgres

// docs/specs/proxy-pool-destination.md: the notice about a pool nobody
// answered for, and a list checked against an answer that changed meanwhile.

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/proxypool"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestProxyPoolReachNotices_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "proxy_pool_reach", carriesDir)
	repo := NewProxyPoolRepository(&DB{DB: db})
	ctx := context.Background()
	use := func(tenant, pool string) {
		t.Helper()
		sn := shared.NewID().String()
		carriesExec(t, db, `INSERT INTO sensors (id, tenant_id, name, api_key_hash, api_key_prefix, status, health, execution_mode) VALUES ($1, $2, $3, $3, 'p', 'active', 'unknown', 'daemon')`, sn, tenant, "reach-"+sn)
		carriesExec(t, db, `INSERT INTO proxy_sensor_assignments (sensor_id, tenant_id, mode, pool_id) VALUES ($1, $2, 'pool', $3)`, sn, tenant, pool)
	}
	member := func(tenant, role, kind, status string) string {
		t.Helper()
		id := shared.NewID().String()
		carriesExec(t, db, `INSERT INTO users (id, email, name, kind, service_tenant_id)
			VALUES ($1, $2, 'r', $3, CASE WHEN $3 = 'service' THEN $4::uuid END)`, id, id+"@reach.test", kind, tenant)
		carriesExec(t, db, `INSERT INTO tenant_members (tenant_id, user_id, role, status) VALUES ($1, $2, $3, $4)`, tenant, id, role, status)
		return id
	}

	a, b := carriesTenant(t, db), carriesTenant(t, db)
	used, answered := carriesPool(t, db, a, "used"), carriesPool(t, db, a, "answered")
	carriesPool(t, db, a, "idle")
	other := carriesPool(t, db, b, "other")
	carriesExec(t, db, `UPDATE proxy_pools SET carries_set_at = now() WHERE id = $1`, answered)
	use(a, used)
	use(a, used)
	use(a, answered)
	use(b, other)

	got := map[string]proxypool.UnansweredPool{}
	for {
		due, err := repo.ClaimUnansweredPools(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		if len(due) == 0 {
			break
		}
		if len(due) > 1 || len(got) > 2 {
			t.Fatalf("a batch of one = %+v after %+v", due, got)
		}
		got[due[0].ID.String()] = due[0]
	}
	if len(got) != 2 || got[used].Name != "used" || got[used].Sensors != 2 || got[used].TenantID.String() != a || got[other].TenantID.String() != b {
		t.Fatalf("pools to ask about = %+v", got)
	}

	owner, admin := member(a, "owner", "person", "active"), member(a, "admin", "person", "active")
	member(a, "viewer", "person", "active")
	member(a, "admin", "person", "suspended")
	// Only the two roles above can hold the right, and a service account
	// neither of them.
	member(a, "member", "service", "active")
	member(b, "owner", "person", "active")
	ids, err := repo.PoolEditors(ctx, shared.MustIDFromString(a))
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		names = append(names, id.String())
	}
	want := []string{owner, admin}
	slices.Sort(names)
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Fatalf("told %v, want the owner and the active administrator %v", names, want)
	}
}

// A list is checked against the answer the pool was read with; when another
// person answered meanwhile, it is refused, not stored.
func TestProxyPools_ListCheckedAgainstAnotherAnswer_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "proxy_pool_reach_list", carriesDir)
	repo := NewProxyPoolRepository(&DB{DB: db})
	ctx := context.Background()
	tenant := shared.MustIDFromString(carriesTenant(t, db))
	id := shared.MustIDFromString(carriesPool(t, db, tenant.String(), "p"))
	first, err := repo.GetPool(ctx, tenant, id)
	if err != nil {
		t.Fatal(err)
	}
	second, err := repo.GetPool(ctx, tenant, id)
	if err == nil {
		err = second.SetCarries(proxypool.AppliesAll, nil)
	}
	if err == nil {
		err = repo.UpdatePool(ctx, second)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.ReplaceEndpoints(ctx, first, nil); !errors.Is(err, proxypool.ErrReachConfirm) {
		t.Fatalf("a list checked against another answer = %v, want ErrReachConfirm", err)
	}
}
