package testdb

import (
	"context"
	"database/sql"
	"net/url"
	"testing"
)

// InZone opens the test database with the session time zone set to zone, for
// a test that a day does not depend on it. It skips like the DB-backed tests
// do when there is no test database. The caller imports the driver.
//
// A session at Pacific/Kiritimati (UTC+14) or Etc/GMT+12 (UTC-12) has
// another date than UTC at every hour of the day, one or the other.
func InZone(t testing.TB, zone string) *sql.DB {
	t.Helper()
	base := URL()
	if base == "" {
		t.Skip("DATABASE_URL not set; skipping DB test")
	}
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("TimeZone", zone)
	u.RawQuery = q.Encode()
	db, err := sql.Open("postgres", u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var got string
	if err := db.QueryRowContext(context.Background(), `SHOW TimeZone`).Scan(&got); err != nil {
		Skipf(t, "cannot reach DATABASE_URL: %v", err)
	}
	if got != zone {
		t.Fatalf("session time zone = %s, want %s", got, zone)
	}
	return db
}
