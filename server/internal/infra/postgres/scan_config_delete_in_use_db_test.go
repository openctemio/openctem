package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/scanprofile"
	"github.com/openctemio/openctem/server/pkg/domain/scanworkflow"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Deleting a scan profile or a scan workflow that scans use is refused. Both
// foreign keys from scans are ON DELETE SET NULL, so the delete used to
// detach the scans silently: a profile took their quality gate, tool
// settings and rule sources with it, and a workflow left them unable to run
// (a scheduled scan failed at its next run with nothing said at delete time).
// Retiring a workflow that has runs is refused the same way, as a retired
// workflow cannot run. A configuration no scan uses is deleted; another
// tenant's scans never hold it; another tenant's id stays not found.
func TestScanConfigDelete_RefusedWhileScansUseIt_DB(t *testing.T) {
	db, ctx := openRegistryDB(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q[:40], err)
		}
	}
	newTenant := func() shared.ID {
		id := shared.NewID()
		exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'config in use', $2)`, id.String(), "ciu-"+id.String())
		t.Cleanup(func() { _, _ = db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, id.String()) })
		return id
	}
	newProfile := func(tenant shared.ID, name string) shared.ID {
		id := shared.NewID()
		exec(`INSERT INTO scan_profiles (id, tenant_id, name) VALUES ($1, $2, $3)`, id.String(), tenant.String(), name)
		return id
	}
	newWorkflow := func(tenant shared.ID, name string) shared.ID {
		id := shared.NewID()
		exec(`INSERT INTO scan_workflows (id, tenant_id, name) VALUES ($1, $2, $3)`, id.String(), tenant.String(), name)
		return id
	}
	tenant, other := newTenant(), newTenant()

	t.Run("profile", func(t *testing.T) {
		used, unused := newProfile(tenant, "used"), newProfile(tenant, "unused")
		scanID := shared.NewID()
		exec(`INSERT INTO scans (id, tenant_id, name, targets, scan_type, scanner_name, profile_id)
		      VALUES ($1, $2, 'daily', ARRAY['example.com'], 'single', 'nuclei', $3)`,
			scanID.String(), tenant.String(), used.String())
		repo := NewScanProfileRepository(&DB{DB: db})

		err := repo.Delete(ctx, tenant, used)
		if !errors.Is(err, scanprofile.ErrProfileInUse) || !errors.Is(err, shared.ErrConflict) {
			t.Fatalf("delete of a profile a scan uses = %v, want ErrProfileInUse (a conflict)", err)
		}
		var kept bool
		if err := db.QueryRowContext(ctx, `SELECT profile_id IS NOT NULL FROM scans WHERE id = $1`, scanID.String()).Scan(&kept); err != nil || !kept {
			t.Fatalf("the scan lost its profile (kept=%v, err=%v)", kept, err)
		}

		if err := repo.Delete(ctx, other, used); !errors.Is(err, shared.ErrNotFound) {
			t.Fatalf("cross-tenant delete of a used profile = %v, want not found", err)
		}
		if err := repo.Delete(ctx, other, unused); !errors.Is(err, shared.ErrNotFound) {
			t.Fatalf("cross-tenant delete of an unused profile = %v, want not found", err)
		}

		if err := repo.Delete(ctx, tenant, unused); err != nil {
			t.Fatalf("delete of an unused profile: %v", err)
		}
		if err := repo.Delete(ctx, tenant, unused); !errors.Is(err, shared.ErrNotFound) {
			t.Fatalf("second delete = %v, want not found", err)
		}

		exec(`UPDATE scans SET profile_id = NULL WHERE id = $1`, scanID.String())
		if err := repo.Delete(ctx, tenant, used); err != nil {
			t.Fatalf("delete after the scan dropped the profile: %v", err)
		}
	})

	t.Run("workflow", func(t *testing.T) {
		used, unused := newWorkflow(tenant, "used"), newWorkflow(tenant, "unused")
		withRuns := newWorkflow(tenant, "with runs")
		scanID, histScan := shared.NewID(), shared.NewID()
		exec(`INSERT INTO scans (id, tenant_id, name, targets, scan_type, scan_workflow_id)
		      VALUES ($1, $2, 'weekly', ARRAY['example.com'], 'workflow', $3)`,
			scanID.String(), tenant.String(), used.String())
		exec(`INSERT INTO scans (id, tenant_id, name, targets, scan_type, scan_workflow_id)
		      VALUES ($1, $2, 'history', ARRAY['example.com'], 'workflow', $3)`,
			histScan.String(), tenant.String(), withRuns.String())
		exec(`INSERT INTO scan_runs (id, tenant_id, scan_workflow_id, trigger_type, status) VALUES ($1, $2, $3, 'manual', 'completed')`,
			shared.NewID().String(), tenant.String(), withRuns.String())
		repo := NewScanWorkflowRepository(&DB{DB: db})

		for name, wf := range map[string]shared.ID{"delete": used, "retire": withRuns} {
			retired, err := repo.Remove(ctx, tenant, wf)
			if !errors.Is(err, scanworkflow.ErrScanWorkflowInUse) || !errors.Is(err, shared.ErrConflict) || retired {
				t.Fatalf("%s of a workflow a scan uses = (retired %v, %v), want ErrScanWorkflowInUse (a conflict)", name, retired, err)
			}
		}
		var live int
		if err := db.QueryRowContext(ctx,
			`SELECT count(*) FROM scan_workflows WHERE id = ANY($1::uuid[]) AND retired_at IS NULL`,
			"{"+used.String()+","+withRuns.String()+"}").Scan(&live); err != nil || live != 2 {
			t.Fatalf("live workflows after the refused removals = %d (err %v), want 2", live, err)
		}

		if _, err := repo.Remove(ctx, other, used); !errors.Is(err, shared.ErrNotFound) {
			t.Fatalf("cross-tenant remove = %v, want not found", err)
		}

		if retired, err := repo.Remove(ctx, tenant, unused); err != nil || retired {
			t.Fatalf("delete of an unused workflow = (retired %v, %v), want deleted", retired, err)
		}

		// Once no scan uses it, the workflow with runs is retired, not deleted.
		exec(`DELETE FROM scans WHERE id = $1`, histScan.String())
		if retired, err := repo.Remove(ctx, tenant, withRuns); err != nil || !retired {
			t.Fatalf("remove of a workflow with runs and no scans = (retired %v, %v), want retired", retired, err)
		}
	})
}
