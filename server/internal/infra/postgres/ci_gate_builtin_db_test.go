package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The built-in enforce set is decided once from the runs judged before the
// cutoff and then frozen: a repository or business unit that turns blocking
// on later, or any later verdict, never adds an organization. Requires
// DATABASE_URL.
func TestCIRunRepository_GateBuiltinEnforce(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewCIRunRepository(&DB{DB: db})
	before := builtinEnforceCutoff.Add(-72 * time.Hour)
	after := builtinEnforceCutoff.Add(72 * time.Hour)

	tenantAt := func(created time.Time) shared.ID {
		id := seedTestTenant(ctx, t, db)
		if _, err := db.ExecContext(ctx, `UPDATE tenants SET created_at = $2 WHERE id = $1`, id.String(), created); err != nil {
			t.Fatal(err)
		}
		return id
	}
	verdict := func(tenant shared.ID, created time.Time, mode, source string) {
		t.Helper()
		asset := seedTestAsset(ctx, t, db, tenant)
		detail, _ := json.Marshal(map[string]any{"policy": map[string]any{"mode": mode, "source": source}})
		if _, err := db.ExecContext(ctx, `
			INSERT INTO ci_runs (id, tenant_id, repository_asset_id, provider, issuer, repository, status, verdict, verdict_detail, created_at)
			VALUES ($1, $2, $3, 'github', 'https://issuer.example.com', 'github.com/acme/api', 'evaluated', 'fail', $4, $5)`,
			shared.NewID().String(), tenant.String(), asset.String(), detail, created); err != nil {
			t.Fatalf("insert run: %v", err)
		}
	}
	stored := func(tenant shared.ID) sql.NullBool {
		var v sql.NullBool
		if err := db.QueryRowContext(ctx, `SELECT ci_builtin_enforce FROM tenants WHERE id = $1`, tenant.String()).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	read := func(tenant shared.ID) bool {
		t.Helper()
		got, err := repo.GateBuiltinEnforce(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	// Judged in enforce mode under the built-in policy before the cutoff:
	// in the frozen set, and stored.
	frozen := tenantAt(before.Add(-24 * time.Hour))
	verdict(frozen, before, cirun.ModeEnforce, cirun.ScopeDefault)
	if !read(frozen) || !stored(frozen).Bool || !stored(frozen).Valid {
		t.Fatal("organization judged under the built-in enforce mode before the cutoff must keep enforce")
	}

	// Defaults stay non-blocking: no run at all, and warn verdicts only.
	if read(tenantAt(before)) {
		t.Error("organization with no runs must stay on warn")
	}
	warnOnly := tenantAt(before)
	verdict(warnOnly, before, cirun.ModeWarn, cirun.ScopeDefault)
	if read(warnOnly) {
		t.Error("organization judged in warn mode must stay on warn")
	}
	// An organization that sets its own mode was never judged under the built-in one.
	own := tenantAt(before)
	verdict(own, before, cirun.ModeEnforce, cirun.ScopeTenant)
	if read(own) {
		t.Error("an enforce verdict of the organization's own policy is not the built-in mode")
	}

	// Repository A turning blocking on after the cutoff does not move the
	// organization: its verdict (source repository) is after the cutoff,
	// and the decision is stored, so even a later read stays false.
	warn := tenantAt(before)
	if read(warn) {
		t.Fatal("warn organization")
	}
	verdict(warn, after, cirun.ModeEnforce, cirun.ScopeRepository)
	verdict(warn, after.Add(time.Hour), cirun.ModeEnforce, cirun.ScopeBusinessUnit)
	if read(warn) || stored(warn).Bool {
		t.Error("an enforce verdict of one repository after the cutoff must not switch the organization")
	}
	// Same when the flag was never decided before those verdicts arrived.
	late := tenantAt(before)
	verdict(late, after, cirun.ModeEnforce, cirun.ScopeRepository)
	if read(late) {
		t.Error("a verdict after the cutoff is never read into the frozen set")
	}

	// New organizations start on warn.
	if read(tenantAt(after)) {
		t.Error("an organization created after the cutoff stays on warn")
	}

	// The decision is stored: later runs do not change it.
	verdict(frozen, after, cirun.ModeWarn, cirun.ScopeDefault)
	if !read(frozen) {
		t.Error("frozen set changed")
	}

	// Unknown tenant: an error, so the caller keeps enforce (fail closed).
	if _, err := repo.GateBuiltinEnforce(ctx, shared.NewID()); err == nil {
		t.Error("unknown tenant must be an error")
	}
}
