package diag

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	_ "github.com/lib/pq"
)

// The built-in check reports numbers, names no account, and changes nothing.
// A database that cannot be read is not "0".
func TestCheckLeakedClearFields_DB(t *testing.T) {
	if c := (Deps{}).checkLeakedClearFields(t.Context()); c.Status != StatusInfo || strings.Contains(c.Summary, "0") {
		t.Fatalf("no database: %+v", c)
	}
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("DATABASE_URL not set")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	tenant, id := uuid.NewString(), uuid.NewString()
	if _, err := db.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, tenant, "org-"+tenant[:8]); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, tenant) })
	if _, err := db.ExecContext(ctx, `INSERT INTO exposure_events (id, tenant_id, event_type, severity, state, title, fingerprint, source, details)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, $1::text, $7, $8)`, id, tenant, "credential_leaked", "high", "active", "planted@example.com", "stealer_log", `{"extra_pass":"planted"}`); err != nil {
		t.Fatal(err)
	}
	c := Deps{DB: db}.checkLeakedClearFields(ctx)
	if c.Status != StatusWarn || c.Fix == "" || strings.Contains(c.Summary+c.Fix+c.Detail, "planted") || strings.Contains(c.Summary+c.Fix, "extra_pass") {
		t.Fatalf("%+v", c)
	}
	var kept bool
	if err := db.QueryRowContext(ctx, `SELECT details->>$2 = $3 FROM exposure_events WHERE id = $1`, id, "extra_pass", "planted").Scan(&kept); err != nil || !kept {
		t.Fatalf("the check changed the row (%v)", err)
	}
}
