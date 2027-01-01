package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/easmalert"
)

// More exposures than one batch reads are all counted: none is left out of the
// alerts. Requires DATABASE_URL.
func TestEASMAlerts_MoreThanOneBatch(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	db := &DB{DB: sqlDB}
	alerts := NewEASMAlerter(db)
	tenant := seedTestTenant(ctx, t, sqlDB)
	other := seedTestTenant(ctx, t, sqlDB)

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()

	const total = 2*easmAlertLoadBatch + 3
	seed := func(tenantID string, n int) []string {
		t.Helper()
		ids, err := queryIDs(ctx, tx, `
			INSERT INTO exposure_events (id, tenant_id, event_type, severity, title, source, fingerprint)
			SELECT gen_random_uuid(), $1::uuid, 'dangling_cname', 'medium', 'Dangling CNAME: h' || n, 'easm_dns', md5($1::uuid::text || '-' || n)
			FROM generate_series(1, $2::int) n
			RETURNING id`, tenantID, n)
		if err != nil {
			t.Fatal(err)
		}
		return ids
	}
	ids := seed(tenant.String(), total)
	// Ids of another organization match nothing.
	ids = append(ids, seed(other.String(), 2)...)

	if err := alerts.EnqueueInTx(ctx, tx, tenant, ids, easmalert.ReasonNew); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	var raw []byte
	if err := sqlDB.QueryRowContext(ctx, `SELECT metadata FROM notification_outbox
		WHERE tenant_id = $1 AND aggregate_type = 'easm_digest'`, tenant.String()).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var d easmDigest
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	// Exposures linked to no asset all belong to the digest.
	got := fmt.Sprintf("count=%d medium=%d", d.Count, d.BySeverity["medium"])
	want := fmt.Sprintf("count=%d medium=%d", total, total)
	if got != want {
		t.Fatalf("digest %s, want %s", got, want)
	}
	var others int
	if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM notification_outbox WHERE tenant_id = $1`,
		other.String()).Scan(&others); err != nil {
		t.Fatal(err)
	}
	if others != 0 {
		t.Fatalf("the other organization got %d notifications", others)
	}
}
