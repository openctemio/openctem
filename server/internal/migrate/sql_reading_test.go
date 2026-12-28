package migrate

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestOwnTransaction(t *testing.T) {
	const one = "" // one transaction
	for _, c := range []struct{ name, sql, want string }{
		{"empty", "", one},
		{"comments only", "-- COMMIT;\n/* COMMIT; */", one},
		{"plain statements", "CREATE TABLE a (b int); DROP TABLE a;", one},

		// Statements of their own.
		{"begin", "BEGIN; SELECT 1; COMMIT;", "BEGIN"},
		{"begin with a mode", "BEGIN ISOLATION LEVEL SERIALIZABLE; SELECT 1;", "BEGIN"},
		{"start transaction", "START\n  TRANSACTION READ WRITE;", "START TRANSACTION"},
		{"commit", "SELECT 1;\nCOMMIT;\nSELECT 2;", "COMMIT"},
		{"commit on the line of another", "SELECT 1; commit; SELECT 2", "COMMIT"},
		{"commit work", "COMMIT WORK;", "COMMIT"},
		{"commit and chain", "COMMIT AND CHAIN;", "COMMIT"},
		{"commit at the very end", "SELECT 1; COMMIT", "COMMIT"},
		{"commit after a comment", "SELECT 1; /* now */ COMMIT -- done\n;", "COMMIT"},
		{"end", "SELECT 1; END;", "END"},
		{"end transaction", "END TRANSACTION;", "END"},
		{"abort", "ABORT;", "ABORT"},
		{"rollback", "ROLLBACK;", "ROLLBACK"},
		{"rollback to a savepoint", "SAVEPOINT s; ROLLBACK TO s; ROLLBACK WORK TO SAVEPOINT s;", one},
		{"prepare transaction", "PREPARE TRANSACTION 'x';", "PREPARE TRANSACTION"},
		{"prepare a statement", "PREPARE p AS SELECT 1;", one},

		// Commits in steps when alone in its file.
		{"call", "CALL backfill(2000);", "CALL"},
		{"vacuum", "VACUUM ANALYZE a;", "VACUUM"},
		{"reindex", "REINDEX SCHEMA public;", "REINDEX"},
		{"do with commit", "DO $$ BEGIN LOOP COMMIT; END LOOP; END $$;", "DO with COMMIT"},
		{"do with commit, language first", "DO LANGUAGE plpgsql $x$ BEGIN COMMIT; END $x$;", "DO with COMMIT"},
		{"do with commit in a plain string", "DO 'BEGIN COMMIT; END';", "DO with COMMIT"},
		{"do with rollback", "DO $$ BEGIN ROLLBACK; END $$;", "DO with ROLLBACK"},
		{"do with call", "DO $$ BEGIN CALL p(); END $$;", "DO with CALL"},
		{"do in a do", "DO $a$ BEGIN DO $b$ BEGIN COMMIT; END $b$; END $a$;", "DO with DO"},
		{"do that only speaks of commit", "DO $$ BEGIN -- COMMIT;\n RAISE NOTICE 'COMMIT;'; END $$;", one},
		{"do with a temporary table", "DO $$ BEGIN CREATE TEMP TABLE x ON COMMIT DROP AS SELECT 1; END; $$;", one},
		{"do with on conflict do", "DO $$ BEGIN INSERT INTO a VALUES (1) ON CONFLICT DO NOTHING; END; $$;", one},

		// Bodies.
		{"do block", "DO $$\nBEGIN\n  NULL;\nEND;\n$$;", one},
		{"tagged function body", "CREATE FUNCTION f() RETURNS void AS $fn$\nBEGIN\n PERFORM $$x$$;\nEND;\n$fn$ LANGUAGE plpgsql;", one},
		{"commit after a body", "DO $$\nBEGIN\nEND;\n$$; COMMIT;", "COMMIT"},
		{"tag is case sensitive", "SELECT $a$ $A$; COMMIT; $a$;", one},
		{"procedure that commits", "CREATE PROCEDURE p() AS $$ BEGIN COMMIT; END; $$ LANGUAGE plpgsql;", one},
		{"parameter is no quote", "PREPARE p AS SELECT $1; COMMIT; PREPARE q AS SELECT $1;", "COMMIT"},
		{"dollar inside a name", "SELECT a$b$ FROM t; COMMIT; SELECT a$b$ FROM t;", "COMMIT"},
		{"atomic body", "CREATE FUNCTION f() RETURNS int BEGIN ATOMIC SELECT 1; SELECT CASE WHEN true THEN 1 END; END; SELECT 1;", one},
		{"commit after an atomic body", "CREATE OR REPLACE PROCEDURE p() BEGIN ATOMIC SELECT 1; END; COMMIT;", "COMMIT"},
		{"rule with two actions", "CREATE RULE r AS ON INSERT TO a DO ALSO (DELETE FROM b; DELETE FROM c); SELECT 1;", one},

		// Strings and names.
		{"string", "SELECT 'x;\nCOMMIT;\n';", one},
		{"doubled quote", "SELECT 'it''s;\nCOMMIT;\n';", one},
		{"backslash in a plain string", `SELECT 'a\'; COMMIT; SELECT 'b';`, "COMMIT"},
		{"escape string", `SELECT E'a\'; COMMIT; '; SELECT 1;`, one},
		{"escape string, doubled backslash", `SELECT e'a\\'; COMMIT;`, "COMMIT"},
		{"escape string in two parts", "SELECT E'a'\n  'b\\'; COMMIT; ';", one},
		{"two strings on one line", `SELECT E'a' 'b\'; COMMIT;`, "COMMIT"},
		{"name that ends in e", `SELECT date'2020\'; COMMIT;`, "COMMIT"},
		{"quoted name", `SELECT 1 AS "x;` + "\nCOMMIT;\n" + `y""z;COMMIT;";`, one},
		{"quoted keyword", `"COMMIT";`, one},
		{"column called end", `SELECT a.end FROM a; CREATE TABLE c ("begin" int, commit text);`, one},
		{"case", "SELECT CASE WHEN a THEN 1\nEND;", one},

		// Comments.
		{"line comment", "SELECT 1 -- it's;\n; -- COMMIT;\nSELECT 2;", one},
		{"block comment", "/* it's\nCOMMIT;\n*/ SELECT 1;", one},
		{"nested block comment", "/* a /* b */\nCOMMIT;\n*/ SELECT 1;", one},
		{"comment marks in a string", "SELECT '/*'; COMMIT; SELECT '*/';", "COMMIT"},
		{"comment marks in a name", `SELECT 1 AS "--"; COMMIT;`, "COMMIT"},
		{"quote in a comment", "-- don't\nCOMMIT; -- don't", "COMMIT"},

		// What cannot be read to its end is never called one transaction.
		{"open string", "SELECT 'x; COMMIT;", "unreadable: a string is not closed"},
		{"open body", "DO $$ BEGIN END;", "unreadable: a string is not closed"},
		{"open name", `SELECT "x;`, "unreadable: a quoted name is not closed"},
		{"open comment", "/* /* */ SELECT 1;", "unreadable: a block comment is not closed"},
		{"open parenthesis", "SELECT (1; COMMIT;", "unreadable: a parenthesis is not closed"},
		{"open atomic body", "CREATE FUNCTION f() RETURNS int BEGIN ATOMIC SELECT 1;", "unreadable: a BEGIN ATOMIC body is not closed"},
		{"other quoting", "SET standard_conforming_strings = off; SELECT 1;", "unreadable: it changes standard_conforming_strings"},
		{"other quoting by function", "SELECT set_config('standard_conforming_strings', 'off', false);", "unreadable: it changes standard_conforming_strings"},
		{"usual quoting", "SET standard_conforming_strings = on; SELECT 1;", one},
	} {
		if got := ownTransaction(c.sql); got != c.want {
			t.Errorf("%s: %q, want %q\n%s", c.name, got, c.want, c.sql)
		}
	}
}

// allMigrationFiles reads every migration file of the repository.
func allMigrationFiles(t *testing.T) map[string]string {
	t.Helper()
	paths, err := filepath.Glob("../../migrations/*.sql")
	if err != nil || len(paths) == 0 {
		t.Fatalf("no migrations found: %v", err)
	}
	out := make(map[string]string, len(paths))
	for _, p := range paths {
		body, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		out[strings.TrimSuffix(filepath.Base(p), ".sql")] = string(body)
	}
	return out
}

// Every migration file that does not run as one transaction, apart from the
// CONCURRENTLY ones. Each was read: add a file here only after reading that a
// failure in it can leave a part behind. Any other file is tried again when a
// table is busy, and its failure leaves the database clean.
func TestMigrationsWithTheirOwnTransactions(t *testing.T) {
	want := map[string]string{
		// One DO block, alone in its file: it commits after every 1,000 findings.
		"002271_finding_closure_backfill.up": "DO with COMMIT",
		// One CALL, alone in its file: the procedure commits after every batch.
		"20261114055218_asset_ip_addresses_backfill.up": "CALL",
	}
	got := map[string]string{}
	for name, body := range allMigrationFiles(t) {
		if runsConcurrently(stripLineComments(body)) {
			continue
		}
		if why := ownTransaction(body); why != "" {
			got[name] = why
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("files that control their own transaction:\n got %v\nwant %v", got, want)
	}
}

// buildBefore recognised a file that only builds an index before its parts were
// read too.
var buildBefore = regexp.MustCompile(`(?is)^\s*CREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\s+` +
	`(?:IF\s+NOT\s+EXISTS\s+)?("[^".]+"|[a-z_][a-z0-9_$]*)\s+ON\s[^;]*;?\s*$`)

// The files that run outside a transaction, without lock_timeout: those with
// the word CONCURRENTLY, exactly as before the SQL was read statement by
// statement. Every one that runs it consists of that one statement.
func TestMigrationsThatRunConcurrently(t *testing.T) {
	var odd []string
	builds := 0
	for name, body := range allMigrationFiles(t) {
		code := stripLineComments(body)
		stmts, err := splitSQL(body)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		statement := false
		for _, s := range stmts {
			for i := range s.words {
				statement = statement || s.word(i) == "concurrently"
			}
		}
		if runsConcurrently(code) != statement || (statement && len(stmts) != 1) {
			odd = append(odd, name)
		}
		if (parseIndexBuild(code).name != "") != buildBefore.MatchString(code) {
			t.Errorf("%s: read as an index build: %q, not as before", name, parseIndexBuild(code).name)
		}
		if parseIndexBuild(code).name != "" {
			builds++
			if !runsConcurrently(code) {
				t.Errorf("%s builds an index concurrently, but would run as one transaction", name)
			}
		}
	}
	sort.Strings(odd)
	if len(odd) > 0 {
		t.Errorf("the word CONCURRENTLY does not stand for the file's only statement in: %v", odd)
	}
	if builds == 0 {
		t.Error("no migration that builds an index concurrently was found")
	}
}
