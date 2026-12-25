package integration

// Migration drop_unused_tables: the two tables without a reader are gone, the
// down migration brings them back empty with their checks and keys, and a
// database that then goes back past catalog_report_stubs still can.

import (
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
)

func TestMigrationDropUnusedTables(t *testing.T) {
	const dir = "../../migrations"
	db := testdb.PrivateDatabase(t, "migdropunused", dir)
	drop := testdb.MigrationVersion(t, dir, "drop_unused_tables")
	stubs := testdb.MigrationVersion(t, dir, "catalog_report_stubs")

	exists := func(table string) bool {
		t.Helper()
		var ok bool
		if err := db.QueryRowContext(t.Context(), `SELECT to_regclass('public.' || $1) IS NOT NULL`, table).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	want := func(when string, there bool) {
		t.Helper()
		for _, table := range []string{"taxonomy_entries", "vulnerability_report_content_archive"} {
			if exists(table) != there {
				t.Errorf("%s: %s exists = %v, want %v", when, table, !there, there)
			}
		}
		// The previous server version still moves the rows of this table when it
		// merges assets, so it must outlive this migration.
		if !exists("exposures") {
			t.Errorf("%s: exposures is gone", when)
		}
	}
	want("after up", false)

	testdb.Migrate(t, db, dir, drop, drop, true)
	want("after down", true)

	if _, err := db.ExecContext(t.Context(), `INSERT INTO taxonomy_entries (namespace, external_id, title) VALUES ('CWE', 'CWE-79', 'kept text')`); err != nil {
		t.Errorf("a valid entry was refused: %v", err)
	}
	for name, q := range map[string]string{
		"a second entry with the same id": `INSERT INTO taxonomy_entries (namespace, external_id) VALUES ('CWE', 'CWE-79')`,
		"a lower-case namespace":          `INSERT INTO taxonomy_entries (namespace, external_id) VALUES ('cwe', 'CWE-80')`,
		"an empty id":                     `INSERT INTO taxonomy_entries (namespace, external_id) VALUES ('CWE', '')`,
		"an archive row without its vulnerability": `INSERT INTO vulnerability_report_content_archive (vulnerability_id, cve_id, title, severity, reference_urls, affected_versions)
			VALUES ('00000000-0000-0000-0000-000000000001', 'CVE-2099-0201', 't', 'low', '[]', '[]')`,
	} {
		if _, err := db.ExecContext(t.Context(), q); err == nil {
			t.Errorf("%s was accepted after the down migration", name)
		}
	}

	// One more step back: the older down migration reads the archive. It is
	// empty now, so the catalog row keeps what it has.
	if _, err := db.ExecContext(t.Context(), `INSERT INTO vulnerabilities (cve_id, title, severity, origin) VALUES ('CVE-2099-0202', 'catalog title', 'high', 'nvd')`); err != nil {
		t.Fatal(err)
	}
	testdb.Migrate(t, db, dir, stubs, stubs, true)
	var title, origin string
	if err := db.QueryRowContext(t.Context(), `SELECT title, origin FROM vulnerabilities WHERE cve_id = 'CVE-2099-0202'`).Scan(&title, &origin); err != nil {
		t.Fatal(err)
	}
	if title != "catalog title" || origin != "nvd" {
		t.Errorf("going back changed a catalog row: title %q, origin %q", title, origin)
	}
	testdb.Migrate(t, db, dir, stubs, stubs, false)
	testdb.Migrate(t, db, dir, drop, drop, false)
	want("after up again", false)
}
