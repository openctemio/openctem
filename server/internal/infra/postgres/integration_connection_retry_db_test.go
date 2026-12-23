package postgres

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Only a Jira connection that waits for an answer is due, never a refused,
// disabled or working one, nor one of a suspended organization. A result is
// not written over a token or an address saved while the test ran.
func TestConnectionRetries_DB(t *testing.T) {
	dsn := testdb.URL()
	if dsn == "" {
		t.Skip("DATABASE_URL not set; skipping connection retry DB test")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	active, suspended := shared.NewID(), shared.NewID()
	for id, status := range map[shared.ID]string{active: "active", suspended: "suspended"} {
		exec(`INSERT INTO tenants (id, name, slug, status) VALUES ($1::uuid, 'Retry', 'rt-' || $1::text, $2)`, id.String(), status)
		t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, id.String()) })
	}
	add := func(tenant shared.ID, name, status, next string) shared.ID {
		id := shared.NewID()
		exec(`INSERT INTO integrations (id, tenant_id, name, category, provider, status, base_url, credentials_encrypted, metadata, next_sync_at)
			VALUES ($1, $2, $3, 'ticketing', 'jira', $4, 'https://jira.example.com', 'old', '{"keep":"me"}', now() + $5::interval)`,
			id.String(), tenant.String(), name, status, next)
		return id
	}
	due := add(active, "waits", "pending", "-1 minute")
	outage := add(active, "outage", "error", "-1 minute")
	add(active, "later", "pending", "10 minutes")
	add(active, "works", "connected", "-1 minute")
	add(active, "off", "disabled", "-1 minute")
	refused := add(active, "refused", "error", "0")
	exec(`UPDATE integrations SET next_sync_at = NULL WHERE id = $1`, refused.String())
	add(suspended, "suspended", "pending", "-1 minute")

	repo := NewIntegrationRepository(&DB{DB: db})
	list, err := repo.ListConnectionRetries(ctx, time.Now(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]*integration.Integration{}
	for _, i := range list {
		if i.TenantID() == active || i.TenantID() == suspended {
			got[i.Name()] = i
		}
	}
	if len(got) != 2 || got["waits"] == nil || got["outage"] == nil {
		t.Fatalf("due: %v", got)
	}

	read := func(id shared.ID) (status, creds, meta string, next sql.NullTime) {
		t.Helper()
		if err := db.QueryRowContext(ctx, `SELECT status, credentials_encrypted, metadata::text, next_sync_at FROM integrations WHERE id = $1`, id.String()).
			Scan(&status, &creds, &meta, &next); err != nil {
			t.Fatal(err)
		}
		return status, creds, meta, next
	}
	i := got["waits"]
	next := time.Now().Add(4 * time.Minute)
	i.SetNextSyncAt(&next)
	if ok, err := repo.RecordConnectionCheck(ctx, i, 3); !ok || err != nil {
		t.Fatalf("record: %v %v", ok, err)
	}
	if status, _, meta, at := read(due); status != "pending" || meta != `{"keep": "me", "connection_retries": 3}` || !at.Valid {
		t.Fatalf("waiting: %s %s %v", status, meta, at)
	}
	i.SetConnected()
	i.SetNextSyncAt(nil)
	if ok, err := repo.RecordConnectionCheck(ctx, i, 0); !ok || err != nil {
		t.Fatalf("record: %v %v", ok, err)
	}
	if status, _, meta, at := read(due); status != "connected" || meta != `{"keep": "me"}` || at.Valid {
		t.Fatalf("answered: %s %s %v", status, meta, at)
	}

	// A new token was saved while the old one was tested.
	exec(`UPDATE integrations SET credentials_encrypted = 'new' WHERE id = $1`, outage.String())
	o := got["outage"]
	o.SetConnected()
	if ok, err := repo.RecordConnectionCheck(ctx, o, 0); ok || err != nil {
		t.Fatalf("a result for the old token was stored: %v %v", ok, err)
	}
	if status, creds, _, _ := read(outage); status != "error" || creds != "new" {
		t.Fatalf("overwritten: %s %s", status, creds)
	}
}
