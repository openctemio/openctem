package controller

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The deadline of a finding on an asset that must not be scanned keeps
// running: it warns and is overdue like any other
// (docs/architecture/out-of-scope.md).
func TestSLAEscalation_DoNotScanKeepsRunning_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "sla_do_not_scan", "../../../migrations")
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	tenant, asset := shared.NewID().String(), shared.NewID().String()
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'sla', $2)`, tenant, "sla-"+tenant)
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type, out_of_scope_kind, out_of_scope_since)
		VALUES ($1, $2, 'fragile.example.com', 'host', 'do_not_scan', now())`, asset, tenant)
	seed := func(started, deadline time.Duration) string {
		id := shared.NewID().String()
		exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, created_at, sla_started_at, sla_deadline, sla_status)
			VALUES ($1::uuid, $2, $3, 'dast', 'nuclei', 'msg', 'high', $1::text, 'new', $4, $4, $5, 'on_track')`,
			id, tenant, asset, time.Now().Add(started), time.Now().Add(deadline))
		return id
	}
	late, soon := seed(-240*time.Hour, -2*time.Hour), seed(-99*time.Hour, time.Hour)
	c := NewSLAEscalationController(db, logger.NewNop())
	pub := &captureBreachPub{}
	c.SetBreachPublisher(pub)
	if _, err := c.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if len(pub.events) != 1 || pub.events[0].FindingID.String() != late {
		t.Errorf("breach notices %+v, want one for %s", pub.events, late)
	}
	for id, want := range map[string]string{late: "overdue", soon: "warning"} {
		var got string
		if err := db.QueryRowContext(ctx, `SELECT sla_status FROM findings WHERE id = $1`, id).Scan(&got); err != nil || got != want {
			t.Errorf("deadline status %s (%v), want %s", got, err, want)
		}
	}
}
