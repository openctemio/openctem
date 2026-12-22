package postgres

import (
	"context"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/ownerconfirm"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The daily owner confirmation pass on the real schema: only eligible assets
// are asked about (crown jewel, or public and critical or high; active or
// stale; with an owner of the asset's own tenant); a confirmed answer older
// than the interval is asked again, a fresh one is not; a disputed row stays;
// a due row of an asset that stopped being eligible goes; a disabled tenant
// is never visited; a tenant runs once a day; another tenant is untouched.
// Requires DATABASE_URL.
func TestOwnerConfirmationRun(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	db := &DB{DB: sqlDB}
	repo := NewOwnerConfirmationRepository(db)
	tenant := seedTestTenant(ctx, t, sqlDB)
	other := seedTestTenant(ctx, t, sqlDB)
	off := seedTestTenant(ctx, t, sqlDB)
	mustExec(t, sqlDB, `UPDATE tenants SET settings = '{"owner_confirmation":{"disabled":true}}'::jsonb WHERE id = $1`, off.String())
	mustExec(t, sqlDB, `UPDATE tenants SET settings = '{"owner_confirmation":{"interval_days":60}}'::jsonb WHERE id = $1`, other.String())

	member := func(tid shared.ID) shared.ID {
		t.Helper()
		u := seedUser(ctx, t, db)
		mustExec(t, sqlDB, `INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'member')`, u.String(), tid.String())
		return u
	}
	asset := func(tid shared.ID, name, status string, crown bool, exposure, crit string, owner *shared.ID) shared.ID {
		t.Helper()
		id := shared.NewID()
		mustExec(t, sqlDB, `INSERT INTO assets (id, tenant_id, name, asset_type, status, is_crown_jewel, exposure, criticality)
			VALUES ($1, $2, $3, 'domain', $4, $5, $6, $7)`, id.String(), tid.String(), name, status, crown, exposure, crit)
		if owner != nil {
			mustExec(t, sqlDB, `INSERT INTO asset_owners (asset_id, user_id, ownership_type) VALUES ($1, $2, 'primary')`, id.String(), owner.String())
		}
		return id
	}
	row := func(tid, id shared.ID) (state string, ok bool) {
		t.Helper()
		err := sqlDB.QueryRowContext(ctx, `SELECT state FROM asset_owner_confirmations WHERE tenant_id = $1 AND asset_id = $2`, tid.String(), id.String()).Scan(&state)
		return state, err == nil
	}

	alice := member(tenant)
	bob := member(tenant)
	foreign := member(other) // a member of another tenant only
	crown := asset(tenant, "crown.example.com", "active", true, "private", "low", &alice)
	public := asset(tenant, "public.example.com", "stale", false, "public", "high", &alice)
	plain := asset(tenant, "plain.example.com", "active", false, "public", "medium", &alice)
	noOwner := asset(tenant, "noowner.example.com", "active", true, "private", "low", nil)
	foreignOwned := asset(tenant, "foreign.example.com", "active", true, "private", "low", &foreign)
	inactive := asset(tenant, "inactive.example.com", "inactive", true, "private", "low", &alice)
	oldConfirmed := asset(tenant, "old.example.com", "active", true, "private", "low", &bob)
	freshConfirmed := asset(tenant, "fresh.example.com", "active", true, "private", "low", &bob)
	disputed := asset(tenant, "disputed.example.com", "active", true, "private", "low", &bob)
	faded := asset(tenant, "faded.example.com", "active", false, "private", "low", &bob) // due row, no longer eligible
	otherAsset := asset(other, "other.example.com", "active", true, "private", "low", nil)
	mustExec(t, sqlDB, `INSERT INTO asset_owner_confirmations (tenant_id, asset_id, state, confirmed_at, answered_at) VALUES
		($1, $2, 'confirmed', now() - interval '200 days', now() - interval '200 days'),
		($1, $3, 'confirmed', now() - interval '10 days', now() - interval '10 days')`, tenant.String(), oldConfirmed.String(), freshConfirmed.String())
	mustExec(t, sqlDB, `INSERT INTO asset_owner_confirmations (tenant_id, asset_id, state, answered_at) VALUES ($1, $2, 'disputed', now())`, tenant.String(), disputed.String())
	mustExec(t, sqlDB, `INSERT INTO asset_owner_confirmations (tenant_id, asset_id, state, requested_at) VALUES ($1, $2, 'due', now())`, tenant.String(), faded.String())

	// A disabled tenant is never offered to the job; the others are, with
	// their interval.
	due, err := repo.DueTenants(ctx, 100000)
	if err != nil {
		t.Fatal(err)
	}
	policy := map[string]int{}
	for _, p := range due {
		policy[p.ID] = p.IntervalDays
	}
	if _, ok := policy[off.String()]; ok {
		t.Error("a disabled tenant must not be due")
	}
	if policy[tenant.String()] != 180 || policy[other.String()] != 60 {
		t.Errorf("intervals: %v", policy)
	}

	res, err := repo.Run(ctx, tenant.String(), 180, ownerconfirm.BatchSize)
	if err != nil {
		t.Fatal(err)
	}
	if res.Skipped {
		t.Fatal("first run must not be skipped")
	}
	want := map[shared.ID]string{crown: "due", public: "due", oldConfirmed: "due", freshConfirmed: "confirmed", disputed: "disputed"}
	for id, st := range want {
		if got, ok := row(tenant, id); !ok || got != st {
			t.Errorf("asset %s: state %q (row %v), want %q", id, got, ok, st)
		}
	}
	for name, id := range map[string]shared.ID{"plain": plain, "no owner": noOwner, "foreign owner": foreignOwned, "inactive": inactive, "faded": faded} {
		if st, ok := row(tenant, id); ok {
			t.Errorf("%s must have no row, has %q", name, st)
		}
	}
	if res.Removed != 1 {
		t.Errorf("removed %d, want 1 (the faded due row)", res.Removed)
	}
	asked := slices.Clone(res.Asked)
	slices.Sort(asked)
	wantAsked := []string{crown.String(), public.String(), oldConfirmed.String()}
	slices.Sort(wantAsked)
	if !slices.Equal(asked, wantAsked) {
		t.Errorf("asked %v, want %v", asked, wantAsked)
	}
	if _, ok := row(other, otherAsset); ok {
		t.Error("another tenant's asset was touched")
	}

	// Once a day: a second run is skipped and changes nothing.
	again, err := repo.Run(ctx, tenant.String(), 180, ownerconfirm.BatchSize)
	if err != nil || !again.Skipped {
		t.Errorf("second run: %+v %v", again, err)
	}

	// The notice names assets for the user owners only (Alice: crown and
	// public; Bob: the re-asked one).
	owners, err := repo.OwnerAssets(ctx, tenant.String(), res.Asked)
	if err != nil {
		t.Fatal(err)
	}
	totals := map[string]int{}
	for _, o := range owners {
		totals[o.UserID] = o.Total
	}
	if totals[alice.String()] != 2 || totals[bob.String()] != 1 || len(totals) != 2 {
		t.Errorf("owner totals %v", totals)
	}
	// Ids of another tenant's assets never yield a name.
	if got, err := repo.OwnerAssets(ctx, other.String(), res.Asked); err != nil || len(got) != 0 {
		t.Errorf("cross-tenant owners: %v %v", got, err)
	}

	// A due question still waiting after 14 days is reminded once.
	mustExec(t, sqlDB, `UPDATE asset_owner_confirmations SET requested_at = now() - interval '15 days' WHERE tenant_id = $1 AND asset_id = $2`, tenant.String(), crown.String())
	mustExec(t, sqlDB, `UPDATE asset_owner_confirmation_runs SET last_run_at = now() - interval '2 days' WHERE tenant_id = $1`, tenant.String())
	third, err := repo.Run(ctx, tenant.String(), 180, ownerconfirm.BatchSize)
	if err != nil || third.Skipped || len(third.Reminded) != 1 || third.Reminded[0] != crown.String() || len(third.Asked) != 0 {
		t.Errorf("reminder run: %+v %v", third, err)
	}
	mustExec(t, sqlDB, `UPDATE asset_owner_confirmation_runs SET last_run_at = now() - interval '2 days' WHERE tenant_id = $1`, tenant.String())
	fourth, _ := repo.Run(ctx, tenant.String(), 180, ownerconfirm.BatchSize)
	if len(fourth.Reminded) != 0 {
		t.Errorf("a question is reminded once: %+v", fourth)
	}

	// A disabled tenant is skipped even when called directly.
	if r, err := repo.Run(ctx, off.String(), 180, ownerconfirm.BatchSize); err != nil || !r.Skipped {
		t.Errorf("disabled tenant run: %+v %v", r, err)
	}
	// The batch limit spreads a big tenant: with room for one, one is asked.
	mustExec(t, sqlDB, `UPDATE asset_owner_confirmation_runs SET last_run_at = now() - interval '2 days' WHERE tenant_id = $1`, tenant.String())
	mustExec(t, sqlDB, `DELETE FROM asset_owner_confirmations WHERE tenant_id = $1`, tenant.String())
	small, err := repo.Run(ctx, tenant.String(), 180, 1)
	if err != nil || len(small.Asked) != 1 {
		t.Errorf("limited run: %+v %v", small, err)
	}
}
