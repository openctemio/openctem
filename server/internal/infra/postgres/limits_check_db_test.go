package postgres

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/apikey"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/limits"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// refusingChecker refuses every addition of one key and records each call.
type refusingChecker struct {
	mu     sync.Mutex
	refuse limits.Key
	calls  []string
	deltas map[limits.Key]int
}

func (c *refusingChecker) Check(_ context.Context, _ shared.ID, key limits.Key, delta int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, string(key))
	if c.deltas == nil {
		c.deltas = map[limits.Key]int{}
	}
	c.deltas[key] += delta
	if key == c.refuse {
		return &limits.ErrLimitReached{Key: key, Limit: 1, Used: 1}
	}
	return nil
}

func (c *refusingChecker) Headroom(_ context.Context, _ shared.ID, key limits.Key) (int, error) {
	if key == c.refuse {
		return 0, nil
	}
	return limits.Unlimited, nil
}

func (c *refusingChecker) RecordRefusals(limits.Key, int) {}

// roomChecker has room for a number of additions of every key.
type roomChecker struct {
	refusingChecker
	room, refused int
	err           error
}

func (c *roomChecker) Headroom(context.Context, shared.ID, limits.Key) (int, error) {
	return c.room, c.err
}

func (c *roomChecker) RecordRefusals(_ limits.Key, n int) { c.refused += n }

func countLimitRows(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	return n
}

func wantLimit(t *testing.T, err error, key limits.Key) {
	t.Helper()
	var lim *limits.ErrLimitReached
	if !errors.As(err, &lim) || lim.Key != key {
		t.Fatalf("want a %s limit refusal, got %v", key, err)
	}
}

// Every insert that counts against a limit is refused before it writes,
// as the application role. Requires DATABASE_URL.
func TestLimitsRefuseAtTheInsert(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	db := &DB{DB: sqlDB}
	suffix := shared.NewID().String()[28:]
	tid := limitsTestTenant(t, sqlDB, "limits-"+suffix)
	user := limitsTestUser(t, sqlDB, "limits-"+suffix+"@example.test")

	t.Run("seats: membership and invitation accept", func(t *testing.T) {
		r := NewTenantRepository(db)
		r.SetLimits(&refusingChecker{refuse: limits.Seats})
		m, _ := tenant.NewMembership(user, tid, tenant.RoleViewer, nil)
		wantLimit(t, r.CreateMembership(ctx, m), limits.Seats)
		inv, err := tenant.NewInvitation(tid, "limits-"+suffix+"@example.test", tenant.RoleViewer, user, []string{"00000000-0000-0000-0000-000000000004"})
		if err != nil {
			t.Fatal(err)
		}
		wantLimit(t, r.AcceptInvitationTx(ctx, inv, m), limits.Seats)
		if n := countLimitRows(t, sqlDB, `SELECT count(*) FROM tenant_members WHERE tenant_id = $1`, tid.String()); n != 0 {
			t.Fatalf("refused membership written: %d", n)
		}
	})

	t.Run("invites_per_day", func(t *testing.T) {
		r := NewTenantRepository(db)
		r.SetLimits(&refusingChecker{refuse: limits.InvitesPerDay})
		inv, err := tenant.NewInvitation(tid, "inv-"+suffix+"@example.test", tenant.RoleViewer, user, []string{"00000000-0000-0000-0000-000000000004"})
		if err != nil {
			t.Fatal(err)
		}
		wantLimit(t, r.CreateInvitation(ctx, inv), limits.InvitesPerDay)
		if n := countLimitRows(t, sqlDB, `SELECT count(*) FROM tenant_invitations WHERE tenant_id = $1`, tid.String()); n != 0 {
			t.Fatalf("refused invitation written: %d", n)
		}
	})

	t.Run("api_keys", func(t *testing.T) {
		r := NewAPIKeyRepository(db)
		r.SetLimits(&refusingChecker{refuse: limits.APIKeys})
		k := apikey.NewAPIKey(shared.NewID(), tid, "k", "hash-"+suffix, "oct_x")
		wantLimit(t, r.Create(ctx, k), limits.APIKeys)
		if n := countLimitRows(t, sqlDB, `SELECT count(*) FROM api_keys WHERE tenant_id = $1`, tid.String()); n != 0 {
			t.Fatalf("refused key written: %d", n)
		}
	})

	t.Run("ci_trusts", func(t *testing.T) {
		r := NewCIRunRepository(db)
		r.SetLimits(&refusingChecker{refuse: limits.CITrusts})
		c := &cirun.TrustConfig{ID: shared.NewID(), TenantID: tid, Name: "gh", Provider: cirun.ProviderGitHub, CreatedAt: time.Now()}
		wantLimit(t, r.CreateTrustConfig(ctx, c), limits.CITrusts)
		if n := countLimitRows(t, sqlDB, `SELECT count(*) FROM ci_trust_configs WHERE tenant_id = $1`, tid.String()); n != 0 {
			t.Fatalf("refused trust written: %d", n)
		}
	})

	t.Run("sensors: the organization's own, not platform sensors", func(t *testing.T) {
		chk := &refusingChecker{refuse: limits.Sensors}
		r := NewSensorRepository(db)
		r.SetLimits(chk)
		s, err := sensordom.NewSensor(tid, "s-"+suffix, sensordom.SensorTypeWorker, "", nil, "")
		if err != nil {
			t.Fatal(err)
		}
		wantLimit(t, r.Create(ctx, s), limits.Sensors)
		if n := countLimitRows(t, sqlDB, `SELECT count(*) FROM sensors WHERE tenant_id = $1`, tid.String()); n != 0 {
			t.Fatalf("refused sensor written: %d", n)
		}

		// A shared sensor is never one of the organization's sensors.
		before := len(chk.calls)
		ps, _ := sensordom.NewSensor(tid, "ps-"+suffix, sensordom.SensorTypeWorker, "", nil, "")
		ps.Scope, ps.TenantID = sensordom.ScopeInstance, nil
		if err := r.Create(ctx, ps); err != nil {
			t.Fatalf("create shared sensor: %v", err)
		}
		_, _ = sqlDB.ExecContext(ctx, `DELETE FROM sensors WHERE id = $1`, ps.ID.String())
		if len(chk.calls) != before {
			t.Fatal("a shared sensor must not count against the sensor limit")
		}

		p := NewSensorPairingRepository(db)
		p.SetLimits(chk)
		_, err = p.Approve(ctx, sensordom.PairingApproval{PairingID: shared.NewID(), TenantID: tid, ApprovedBy: user, Now: time.Now()}, nil)
		wantLimit(t, err, limits.Sensors)
		// A re-pair replaces an existing sensor: no limit check (the
		// unknown request is then simply not found).
		repair := shared.NewID()
		before = len(chk.calls)
		if _, err = p.Approve(ctx, sensordom.PairingApproval{PairingID: shared.NewID(), TenantID: tid, ApprovedBy: user, Now: time.Now()}, &repair); err == nil {
			t.Fatal("unknown request must not be approved")
		}
		if len(chk.calls) != before {
			t.Fatal("a re-pair must not count against the sensor limit")
		}
	})

	t.Run("assets: create and the new rows of an ingest batch", func(t *testing.T) {
		r := NewAssetRepository(db)
		existing, _ := asset.NewAssetWithTenant(tid, "old-"+suffix+".example.test", asset.AssetTypeDomain, asset.CriticalityMedium)
		if err := r.Create(ctx, existing); err != nil {
			t.Fatal(err)
		}

		chk := &refusingChecker{refuse: limits.Assets}
		r.SetLimits(chk)
		a, _ := asset.NewAssetWithTenant(tid, "new-"+suffix+".example.test", asset.AssetTypeDomain, asset.CriticalityMedium)
		wantLimit(t, r.Create(ctx, a), limits.Assets)

		_, _, _, err := r.UpsertBatch(ctx, []*asset.Asset{a})
		wantLimit(t, err, limits.Assets)
		if n := countLimitRows(t, sqlDB, `SELECT count(*) FROM assets WHERE tenant_id = $1`, tid.String()); n != 1 {
			t.Fatalf("refused assets written: %d rows", n)
		}

		// Re-ingesting only assets that exist adds nothing: delta 0 passes
		// without a check, even at the limit.
		counting := &refusingChecker{refuse: limits.Assets}
		r.SetLimits(counting)
		again, _ := asset.NewAssetWithTenant(tid, "old-"+suffix+".example.test", asset.AssetTypeDomain, asset.CriticalityMedium)
		if _, _, _, err := r.UpsertBatch(ctx, []*asset.Asset{again}); err != nil {
			t.Fatalf("an update of an existing asset must pass at the limit: %v", err)
		}

		// A mixed batch with room for one: the first new name in batch order
		// is stored (a repeat of it is not counted again), the second is
		// refused by name, and the known asset is updated.
		mixed := &roomChecker{room: 1}
		r.SetLimits(mixed)
		mk := func(prefix string) *asset.Asset {
			a, _ := asset.NewAssetWithTenant(tid, prefix+"-"+suffix+".example.test", asset.AssetTypeDomain, asset.CriticalityMedium)
			return a
		}
		z, zAgain, old2, n := mk("z"), mk("z"), mk("old"), mk("a")
		_, _, stored, err := r.UpsertBatch(ctx, []*asset.Asset{z, zAgain, old2, n})
		var over *asset.OverLimitError
		if !errors.As(err, &over) || len(over.Names) != 1 || !over.Names[n.Name()] {
			t.Fatalf("refused %v, want only %s", err, n.Name())
		}
		if len(stored) != 2 || stored[z.Name()].IsZero() || stored[old2.Name()].IsZero() {
			t.Fatalf("stored %v, want the first new asset and the known one", stored)
		}
		if mixed.refused != 1 {
			t.Fatalf("refusals counted: %d, want 1", mixed.refused)
		}
		// Unreadable: nothing is written and the error says so.
		r.SetLimits(&roomChecker{err: &limits.ErrLimitReached{Key: limits.Assets, Unavailable: true}})
		if _, _, _, err := r.UpsertBatch(ctx, []*asset.Asset{mk("b"), old2}); err == nil || errors.As(err, &over) {
			t.Fatalf("an unreadable limit: %v, want the whole batch refused", err)
		}
		_, _ = sqlDB.ExecContext(ctx, `DELETE FROM assets WHERE tenant_id = $1`, tid.String())
	})
}
