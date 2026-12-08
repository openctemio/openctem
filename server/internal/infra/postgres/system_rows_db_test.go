package postgres

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/scanprofile"
	"github.com/openctemio/openctem/server/pkg/domain/scanworkflow"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// A platform system row is shared with every organization only when it is
// flagged AND owned by the system tenant. A tenant's own row that carries
// the flag stays that tenant's: another organization cannot list, open,
// name, pin, read a version of or copy it.

// seedSystemRowsFixture inserts, under one search marker, a genuine system
// row and a flagged row owned by owner into table (scan_profiles or
// scan_workflows) and returns their ids.
func seedSystemRowsFixture(ctx context.Context, t *testing.T, db *sql.DB, table, flag string, owner shared.ID, marker string) (system, flagged shared.ID) {
	t.Helper()
	system, flagged = shared.NewID(), shared.NewID()
	// table and flag are test constants, never input.
	insert := `INSERT INTO ` + table + ` (id, tenant_id, name, ` + flag + `) VALUES ($1, $2, $3, TRUE)`
	if _, err := db.ExecContext(ctx, insert, system.String(), tenant.SystemTenantID, marker+" system"); err != nil {
		t.Fatalf("seed system %s: %v", table, err)
	}
	if _, err := db.ExecContext(ctx, insert, flagged.String(), owner.String(), marker+" flagged"); err != nil {
		t.Fatalf("seed flagged %s: %v", table, err)
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM `+table+` WHERE id = ANY($1::uuid[])`,
			"{"+system.String()+","+flagged.String()+"}")
	})
	return system, flagged
}

// systemRowIDs returns the ids query (one $1 = the system tenant) selects.
func systemRowIDs(ctx context.Context, t *testing.T, db *sql.DB, query string) []shared.ID {
	t.Helper()
	rows, err := db.QueryContext(ctx, query, tenant.SystemTenantID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []shared.ID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		out = append(out, shared.MustIDFromString(id))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSystemScanProfilesAreBoundToTheSystemTenant(t *testing.T) {
	ctx := context.Background()
	db := openScanDB(t)
	repo := NewScanProfileRepository(&DB{DB: db})
	owner, other := seedScanTriggerTenant(ctx, t, db), seedScanTriggerTenant(ctx, t, db)
	marker := "sysrow-" + shared.NewID().String()
	system, flagged := seedSystemRowsFixture(ctx, t, db, "scan_profiles", "is_system", owner, marker)

	// Every seeded platform profile stays visible to an ordinary tenant.
	for _, id := range systemRowIDs(ctx, t, db, `SELECT id FROM scan_profiles WHERE is_system AND tenant_id = $1`) {
		if _, err := repo.GetAccessibleByID(ctx, other, id); err != nil {
			t.Errorf("platform profile %s not accessible to a tenant: %v", id, err)
		}
		if _, err := repo.GetByIDWithSystemFallback(ctx, other, id); err != nil {
			t.Errorf("platform profile %s not found with system fallback: %v", id, err)
		}
	}

	list := func(tn shared.ID) map[shared.ID]bool {
		t.Helper()
		res, err := repo.ListWithSystemProfiles(ctx, tn, scanprofile.Filter{Search: marker}, pagination.New(1, 100))
		if err != nil {
			t.Fatal(err)
		}
		out := map[shared.ID]bool{}
		for _, p := range res.Data {
			out[p.ID] = true
		}
		return out
	}

	// The genuine system profile: every tenant.
	for _, tn := range []shared.ID{owner, other} {
		if _, err := repo.GetAccessibleByID(ctx, tn, system); err != nil {
			t.Errorf("GetAccessibleByID(system) for %s: %v", tn, err)
		}
		if _, err := repo.GetByIDWithSystemFallback(ctx, tn, system); err != nil {
			t.Errorf("GetByIDWithSystemFallback(system) for %s: %v", tn, err)
		}
		if !list(tn)[system] {
			t.Errorf("ListWithSystemProfiles for %s misses the system profile", tn)
		}
	}

	// The flagged tenant profile: its owner only.
	if _, err := repo.GetAccessibleByID(ctx, owner, flagged); err != nil {
		t.Errorf("owner cannot open its own flagged profile: %v", err)
	}
	if !list(owner)[flagged] {
		t.Error("owner's list misses its own flagged profile")
	}
	if _, err := repo.GetAccessibleByID(ctx, other, flagged); err == nil {
		t.Error("another tenant opened a tenant profile through its system flag (GetAccessibleByID)")
	}
	if _, err := repo.GetByIDWithSystemFallback(ctx, other, flagged); err == nil {
		t.Error("another tenant opened a tenant profile through its system flag (GetByIDWithSystemFallback)")
	}
	if list(other)[flagged] {
		t.Error("another tenant listed a tenant profile through its system flag")
	}
}

func TestSystemScanWorkflowsAreBoundToTheSystemTenant(t *testing.T) {
	ctx := context.Background()
	db := openScanDB(t)
	repo := NewScanWorkflowRepository(&DB{DB: db})
	owner, other := seedScanTriggerTenant(ctx, t, db), seedScanTriggerTenant(ctx, t, db)
	marker := "sysrow-" + shared.NewID().String()
	system, flagged := seedSystemRowsFixture(ctx, t, db, "scan_workflows", "is_system_template", owner, marker)

	// Every seeded platform workflow stays visible to an ordinary tenant.
	seeded := systemRowIDs(ctx, t, db, `SELECT id FROM scan_workflows WHERE is_system_template AND tenant_id = $1`)
	if len(seeded) < 2 {
		t.Fatalf("expected the migrated platform workflows, found %d", len(seeded))
	}
	names, err := repo.TemplateNames(ctx, other, seeded)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range seeded {
		if _, err := repo.GetSystemTemplateByID(ctx, id); err != nil {
			t.Errorf("platform workflow %s is not a system template: %v", id, err)
		}
		if names[id] == "" {
			t.Errorf("platform workflow %s not named for a tenant", id)
		}
	}

	list := func(tn shared.ID) map[shared.ID]bool {
		t.Helper()
		res, err := repo.ListWithSystemTemplates(ctx, tn, scanworkflow.Filter{Search: marker}, pagination.New(1, 100))
		if err != nil {
			t.Fatal(err)
		}
		out := map[shared.ID]bool{}
		for _, w := range res.Data {
			out[w.ID] = true
		}
		return out
	}
	spec := scanworkflow.SpecOf(&scanworkflow.Workflow{Settings: scanworkflow.DefaultSettings(),
		Steps: []*scanworkflow.Step{{ID: shared.NewID(), StepKey: "a", StepOrder: 1, Tool: "subfinder", Condition: scanworkflow.AlwaysCondition()}}})

	// The genuine system workflow: every tenant lists, names, pins and reads it.
	if _, err := repo.GetSystemTemplateByID(ctx, system); err != nil {
		t.Errorf("GetSystemTemplateByID(system): %v", err)
	}
	for _, tn := range []shared.ID{owner, other} {
		if !list(tn)[system] {
			t.Errorf("ListWithSystemTemplates for %s misses the system workflow", tn)
		}
		if n, err := repo.TemplateNames(ctx, tn, []shared.ID{system}); err != nil || n[system] == "" {
			t.Errorf("TemplateNames(system) for %s = %v %v", tn, n, err)
		}
		if v, _, err := repo.PinVersion(ctx, tn, system, spec); err != nil || v != 1 {
			t.Errorf("PinVersion(system) for %s = %d %v, want the shared version 1", tn, v, err)
		}
		if _, err := repo.GetVersion(ctx, tn, system, 1); err != nil {
			t.Errorf("GetVersion(system) for %s: %v", tn, err)
		}
	}

	// The flagged tenant workflow: its owner only.
	if !list(owner)[flagged] {
		t.Error("owner's list misses its own flagged workflow")
	}
	if v, _, err := repo.PinVersion(ctx, owner, flagged, spec); err != nil || v != 1 {
		t.Fatalf("owner pins its own flagged workflow: %d %v", v, err)
	}
	if _, err := repo.GetSystemTemplateByID(ctx, flagged); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("a tenant workflow was returned as a system template: %v", err)
	}
	if list(other)[flagged] {
		t.Error("another tenant listed a tenant workflow through its system flag")
	}
	if n, err := repo.TemplateNames(ctx, other, []shared.ID{flagged}); err != nil || n[flagged] != "" {
		t.Errorf("another tenant named a tenant workflow through its system flag: %v %v", n, err)
	}
	if _, _, err := repo.PinVersion(ctx, other, flagged, spec); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("another tenant pinned a tenant workflow through its system flag: %v", err)
	}
	if _, err := repo.GetVersion(ctx, other, flagged, 1); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("another tenant read a tenant workflow version through its system flag: %v", err)
	}
	var versions int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM scan_workflow_versions WHERE scan_workflow_id = $1`,
		flagged.String()).Scan(&versions); err != nil || versions != 1 {
		t.Errorf("flagged workflow has %d versions (%v), want only the owner's one", versions, err)
	}

	// Lineage: a copy may name a system workflow as its source, never a
	// flagged tenant workflow.
	cp := shared.NewID()
	if _, err := db.ExecContext(ctx, `INSERT INTO scan_workflows (id, tenant_id, name) VALUES ($1, $2, $3)`,
		cp.String(), other.String(), marker+" copy"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM scan_workflows WHERE id = $1`, cp.String())
	})
	if err := repo.SetLineage(ctx, other, cp, system, spec); err != nil {
		t.Errorf("SetLineage from the system workflow: %v", err)
	}
	if err := repo.SetLineage(ctx, other, cp, flagged, spec); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("SetLineage from a flagged tenant workflow = %v, want not found", err)
	}
}
