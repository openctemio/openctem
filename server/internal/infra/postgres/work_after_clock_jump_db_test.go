package postgres

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/dashboardfact"
	"github.com/openctemio/openctem/server/pkg/domain/ownerconfirm"
	"github.com/openctemio/openctem/server/pkg/domain/retest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The work of one organization waits for a stored time. When the server clock
// ran hours ahead and was set back, that time lies in the future: the work is
// due at once. A time within the tolerance still counts as now.
func TestOrganizationWork_DueAgainAfterTheClockWasSetBack_DB(t *testing.T) {
	ctx := context.Background()
	db := openSensorDB(t)
	pg := &DB{DB: db}
	tenant := seedTestTenant(ctx, t, db)
	mustExec(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'www.example.com', 'domain')`,
		shared.NewID().String(), tenant.String())
	mustExec(t, db, `UPDATE tenants SET settings = '{"retest":{"auto_enabled":true}}'::jsonb WHERE id = $1`, tenant.String())

	health, owners := NewAssetHealthRepository(pg), NewOwnerConfirmationRepository(pg)
	facts, retests := NewDashboardFactsRepository(pg), NewFindingRetestRepository(pg)
	const many = 100000

	cases := []struct {
		name  string
		store string // $2 is the clock's lead in seconds
		due   func(t *testing.T) bool
	}{
		{"asset health", `INSERT INTO asset_health_runs (tenant_id, refreshed_at) VALUES ($1, now() + make_interval(secs => $2))
			ON CONFLICT (tenant_id) DO UPDATE SET refreshed_at = EXCLUDED.refreshed_at`, func(t *testing.T) bool {
			ids, err := health.DueTenants(ctx, time.Hour, many)
			if err != nil {
				t.Fatal(err)
			}
			return slices.Contains(ids, tenant.String())
		}},
		{"owner confirmation", `INSERT INTO asset_owner_confirmation_runs (tenant_id, last_run_at) VALUES ($1, now() + make_interval(secs => $2))
			ON CONFLICT (tenant_id) DO UPDATE SET last_run_at = EXCLUDED.last_run_at`, func(t *testing.T) bool {
			due, err := owners.DueTenants(ctx, many)
			if err != nil {
				t.Fatal(err)
			}
			listed := slices.ContainsFunc(due, func(p ownerconfirm.TenantPolicy) bool { return p.ID == tenant.String() })
			var one int
			claimed := db.QueryRowContext(ctx, ownerConfirmationClaimSQL, tenant.String()).Scan(&one) == nil
			if listed != claimed {
				t.Fatalf("listed %v but claimed %v", listed, claimed)
			}
			return listed
		}},
		{"dashboard reconciliation", `INSERT INTO dash_fact_status (tenant_id, rebuilt_at, reconciled_at)
			VALUES ($1, now() - interval '2 days', now() + make_interval(secs => $2))
			ON CONFLICT (tenant_id) DO UPDATE SET rebuilt_at = EXCLUDED.rebuilt_at, reconciled_at = EXCLUDED.reconciled_at`, func(t *testing.T) bool {
			runs, err := facts.PendingRunsForPlatform(ctx, 24*time.Hour, many)
			if err != nil {
				t.Fatal(err)
			}
			return slices.ContainsFunc(runs, func(p dashboardfact.PendingRun) bool {
				return p.TenantID == tenant && p.Kind == dashboardfact.RunNightly
			})
		}},
		{"dashboard age marking", `INSERT INTO dash_fact_status (tenant_id, rebuilt_at, aged_marked_at)
			VALUES ($1, now() - interval '2 days', now() + make_interval(secs => $2))
			ON CONFLICT (tenant_id) DO UPDATE SET rebuilt_at = EXCLUDED.rebuilt_at, aged_marked_at = EXCLUDED.aged_marked_at`, func(t *testing.T) bool {
			due, err := facts.AgedMarkingDueForPlatform(ctx, 24*time.Hour, many)
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(due, func(d dashboardfact.AgedMarkingDue) bool { return d.TenantID == tenant })
			if i >= 0 && due[i].Since.After(time.Now()) {
				t.Fatalf("marks from %v, which is in the future: nothing would be marked", due[i].Since)
			}
			return i >= 0
		}},
		{"automatic retest", `INSERT INTO finding_retest_cursors (tenant_id, next_run_at, updated_at)
			VALUES ($1, now() + make_interval(secs => $2) + interval '15 minutes', now() + make_interval(secs => $2))
			ON CONFLICT (tenant_id) DO UPDATE SET next_run_at = EXCLUDED.next_run_at, updated_at = EXCLUDED.updated_at`, func(t *testing.T) bool {
			due, err := retests.ListDueAutoTenants(ctx, time.Now(), many)
			if err != nil {
				t.Fatal(err)
			}
			return slices.ContainsFunc(due, func(a retest.AutoTenant) bool { return a.TenantID == tenant })
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mustExec(t, db, c.store, tenant.String(), time.Minute.Seconds())
			if c.due(t) {
				t.Fatal("due although it just ran")
			}
			mustExec(t, db, c.store, tenant.String(), (7 * time.Hour).Seconds())
			if !c.due(t) {
				t.Fatal("waits until the clock reaches the stored time")
			}
		})
	}
}

// A connection read while the clock was ahead is read again at its normal
// interval. The time the tracker asked to wait is never shortened.
func TestJiraChanges_DueAgainAfterTheClockWasSetBack_DB(t *testing.T) {
	h := newJiraChangesDB(t)
	h.on(h.tenantA, h.jiraA)
	set := func(q string) {
		t.Helper()
		h.exec(`UPDATE jira_change_reads SET lease_token = NULL, lease_until = NULL, wait_until = NULL,
			last_run_at = now(), next_run_at = now() + interval '1 minute' WHERE tenant_id = $1`, h.tenantA.String())
		h.exec(`UPDATE jira_change_reads SET `+q+` WHERE tenant_id = $1`, h.tenantA.String())
	}
	for _, c := range []struct {
		name, set string
		due       bool
	}{
		{"longest normal gap", `next_run_at = now() + interval '66 minutes'`, false},
		{"next turn hours ahead", `next_run_at = now() + interval '7 hours'`, true},
		{"a running round", `next_run_at = now(), lease_until = now() + interval '1 minute'`, false},
		{"a lease hours ahead", `next_run_at = now(), lease_until = now() + interval '7 hours'`, true},
		{"the tracker asked to wait", `next_run_at = now() + interval '7 hours', wait_until = now() + interval '7 hours'`, false},
	} {
		set(c.set)
		if got := len(h.claim()) == 1; got != c.due {
			t.Errorf("%s: due = %v, want %v", c.name, got, c.due)
		}
	}
}
