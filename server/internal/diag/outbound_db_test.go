package diag

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"

	_ "github.com/lib/pq"
)

// The doctor warns when the saved outbound connections cannot be used by this
// server's key, names nothing of them, and changes nothing.
func TestCheckOutboundConnections_DB(t *testing.T) {
	if c := (Deps{}).checkOutboundConnections(t.Context()); c.Status != StatusInfo {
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
	const key = "network.outbound"
	var before []byte
	err = db.QueryRowContext(ctx, `SELECT value FROM platform_settings WHERE key = $1`, key).Scan(&before)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if before == nil {
			_, _ = db.ExecContext(ctx, `DELETE FROM platform_settings WHERE key = $1`, key)
			return
		}
		_, _ = db.ExecContext(ctx, `UPDATE platform_settings SET value = $2 WHERE key = $1`, key, string(before))
	})
	set := func(v string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, `INSERT INTO platform_settings (key, value) VALUES ($1, $2)
			ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, key, v); err != nil {
			t.Fatal(err)
		}
	}

	set(`{"mode":"console","default":"p1","proxies":[{"id":"p1","url":"http://planted.example.com:3128","username":"planted"}],"credentials_encrypted":"bm90LWEtc2VhbGVkLXZhbHVl"}`)
	c := Deps{DB: db}.checkOutboundConnections(ctx)
	if c.Status != StatusWarn || c.Fix == "" ||
		!strings.HasPrefix(c.Summary, "Outbound connections are saved but cannot be used") ||
		strings.Contains(c.Summary+c.Fix+c.Detail, "planted") {
		t.Fatalf("unusable: %+v", c)
	}

	set(`{"mode":"environment"}`)
	if c := (Deps{DB: db}).checkOutboundConnections(ctx); c.Status != StatusPass {
		t.Fatalf("server environment: %+v", c)
	}
}
