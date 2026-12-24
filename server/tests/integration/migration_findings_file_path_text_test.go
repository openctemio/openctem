package integration

// Migrations findings_drop_file_path_index and findings_file_path_text: the
// column takes a whole address, and neither the table nor any index that stays
// is written again.

import (
	"context"
	"maps"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
)

func TestMigrationFindingsFilePathText(t *testing.T) {
	const dir = "../../migrations"
	ctx := context.Background()
	db := testdb.PrivateDatabase(t, "migfilepath", dir)
	index := testdb.MigrationVersion(t, dir, "findings_drop_file_path_index")
	column := testdb.MigrationVersion(t, dir, "findings_file_path_text")

	kind := func() string {
		t.Helper()
		var v string
		if err := db.QueryRowContext(ctx, `SELECT format_type(atttypid, atttypmod) FROM pg_attribute
			WHERE attrelid = 'findings'::regclass AND attname = 'file_path'`).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	// The file of the table and of each of its indexes: a rewrite gives a new one.
	files := func() map[string]string {
		t.Helper()
		rows, err := db.QueryContext(ctx, `SELECT c.relname, pg_relation_filenode(c.oid)::text FROM pg_class c
			WHERE c.oid = 'findings'::regclass OR c.oid IN (SELECT indexrelid FROM pg_index WHERE indrelid = 'findings'::regclass)`)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		out := map[string]string{}
		for rows.Next() {
			var name, file string
			if err := rows.Scan(&name, &file); err != nil {
				t.Fatal(err)
			}
			out[name] = file
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	const dropped = "idx_findings_file_path"

	if got := kind(); got != "text" {
		t.Fatalf("after up: file_path is %s, want text", got)
	}
	if _, ok := files()[dropped]; ok {
		t.Fatalf("after up: %s is still there", dropped)
	}

	// Down brings the index back and keeps the column.
	testdb.Migrate(t, db, dir, column, column, true)
	testdb.Migrate(t, db, dir, index, index, true)
	if got := kind(); got != "text" {
		t.Fatalf("after down: file_path is %s, want text", got)
	}
	if _, ok := files()[dropped]; !ok {
		t.Fatalf("after down: %s is missing", dropped)
	}

	// The database as it was before: up again on the old column.
	if _, err := db.ExecContext(ctx, `ALTER TABLE findings ALTER COLUMN file_path TYPE character varying(1000)`); err != nil {
		t.Fatal(err)
	}
	before := files()
	if len(before) < 20 || before["idx_findings_file_path_trgm"] == "" {
		t.Fatalf("only %d files read", len(before))
	}
	testdb.Migrate(t, db, dir, index, index, false)
	testdb.Migrate(t, db, dir, column, column, false)
	delete(before, dropped)
	if after := files(); !maps.Equal(before, after) {
		t.Fatalf("the migration rewrote a file:\nbefore %v\nafter  %v", before, after)
	}
	if got := kind(); got != "text" {
		t.Fatalf("after up again: file_path is %s, want text", got)
	}
}
