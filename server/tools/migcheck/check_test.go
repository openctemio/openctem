package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// checkFixture runs every rule over one testdata file, the whole testdata
// directory standing in for the migrations directory.
func checkFixture(t *testing.T, name string) []Finding {
	t.Helper()
	all, err := upFiles("testdata")
	if err != nil {
		t.Fatal(err)
	}
	var dirFiles []parsed
	for _, p := range all {
		f, err := parseFile(p)
		if err != nil {
			t.Fatal(err)
		}
		dirFiles = append(dirFiles, f)
	}
	self := filepath.Join("testdata", name)
	f, err := parseFile(self)
	if err != nil {
		t.Fatal(err)
	}
	return Check([]parsed{f}, dirFiles)
}

func rulesOf(fs []Finding) []string {
	out := []string{}
	for _, f := range fs {
		r := f.Rule
		if r == "" {
			r = "marker"
		}
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// Every rule is proven by a fixture it fails on and one it passes.
func TestRules(t *testing.T) {
	cases := map[string][]string{
		"bad_index.up.sql":                     {"index"},
		"bad_index_unique_constraint.up.sql":   {"index"},
		"bad_index_in_do.up.sql":               {"index"},
		"bad_index_other_rule_marker.up.sql":   {"index"},
		"good_index.up.sql":                    {},
		"good_index_new_table.up.sql":          {},
		"good_index_partitioned_parent.up.sql": {},
		"bad_constraint.up.sql":                {"constraint"},
		"bad_constraint_check.up.sql":          {"constraint"},
		"good_constraint.up.sql":               {},
		"bad_validate.up.sql":                  {"validate"},
		"good_validate.up.sql":                 {},
		"bad_not_null.up.sql":                  {"not-null"},
		"good_not_null.up.sql":                 {},
		"bad_type.up.sql":                      {"type"},
		"good_type.up.sql":                     {},
		"bad_dml.up.sql":                       {"dml", "dml"},
		"bad_dml_cte.up.sql":                   {"dml"},
		"good_dml.up.sql":                      {},
		"bad_marker_no_reason.up.sql":          {"dml", "marker"},
		"bad_marker_placeholder.up.sql":        {"dml", "marker"},
		"bad_marker_unknown_rule.up.sql":       {"index", "marker"},
	}
	files, err := filepath.Glob("testdata/*_*.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range files {
		name := filepath.Base(p)
		if strings.HasPrefix(name, "0") {
			continue // the earlier migrations good_not_null relies on
		}
		if _, ok := cases[name]; !ok {
			t.Errorf("fixture %s has no expectation in TestRules", name)
		}
	}
	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			got := checkFixture(t, name)
			if !reflect.DeepEqual(rulesOf(got), want) {
				t.Fatalf("rules = %v, want %v\n%v", rulesOf(got), want, got)
			}
		})
	}
}

// SET NOT NULL is safe only after a check validated in an EARLIER file.
func TestNotNullNeedsAnEarlierValidatedCheck(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) parsed {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := parseFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	add := write("000001_add.up.sql", `ALTER TABLE t ADD CONSTRAINT c_nn CHECK (col IS NOT NULL) NOT VALID;`)
	set := write("000002_set.up.sql", `ALTER TABLE t ALTER COLUMN col SET NOT NULL;`)
	val := write("000003_validate.up.sql", `ALTER TABLE t VALIDATE CONSTRAINT c_nn;`)
	if got := rulesOf(Check([]parsed{set}, []parsed{add, set, val})); !reflect.DeepEqual(got, []string{"not-null"}) {
		t.Fatalf("validated only after the SET NOT NULL: %v, want [not-null]", got)
	}
	if got := rulesOf(Check([]parsed{set}, []parsed{add, set})); !reflect.DeepEqual(got, []string{"not-null"}) {
		t.Fatalf("never validated: %v, want [not-null]", got)
	}
	val0 := write("000001_validate.up.sql", `ALTER TABLE t VALIDATE CONSTRAINT c_nn;`)
	add0 := write("000000_add.up.sql", `ALTER TABLE t ADD CONSTRAINT c_nn CHECK (col IS NOT NULL) NOT VALID;`)
	if got := rulesOf(Check([]parsed{set}, []parsed{add0, val0, set})); len(got) != 0 {
		t.Fatalf("validated earlier: %v, want none", got)
	}
}

// A table created by another new file of the same change is new as well.
func TestTableCreatedByAnotherNewFileIsNew(t *testing.T) {
	a := parsed{path: "a.up.sql", stmts: statements(`CREATE TABLE widgets (id uuid PRIMARY KEY);`)}
	b := parsed{path: "b.up.sql", stmts: statements(`CREATE INDEX idx_widgets ON widgets (id); UPDATE widgets SET id = id;`)}
	if got := Check([]parsed{a, b}, []parsed{a, b}); len(got) != 0 {
		t.Fatalf("findings on a new table: %v", got)
	}
	if got := rulesOf(Check([]parsed{b}, []parsed{a, b})); !reflect.DeepEqual(got, []string{"dml", "index"}) {
		t.Fatalf("an existing table: %v, want [dml index]", got)
	}
}

func TestStatementsIgnoreCommentsAndLiterals(t *testing.T) {
	got := statements(`-- CREATE INDEX idx ON t (a);
/* UPDATE t SET a = 1; */
INSERT INTO t (a) VALUES ('UPDATE t SET a = 1; x'), ($q$ DELETE FROM t; $q$);
SELECT 1`)
	want := []stmt{{text: "insert into t (a) values ('?'), ( $body$ )"}, {text: "select 1"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("statements = %#v, want %#v", got, want)
	}
}

// The script runs the rules: a lock-unsafe file fails check-migrations.sh,
// the destructive-change label does not waive it, and a safe file passes.
func TestCheckMigrationsScriptRunsTheRules(t *testing.T) {
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "check-migrations.sh"))
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(env []string, file string) (string, int) {
		abs, err := filepath.Abs(filepath.Join("testdata", file))
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), "bash", script, abs) // #nosec G204 -- test runs the repo's own script
		cmd.Env = append(os.Environ(), append(env, "MIGCHECK_BIN="+self, "MIGCHECK_AS_MAIN=1")...)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err = cmd.Run()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok { //nolint:errorlint // the exit code of this command
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return out.String(), code
	}
	if out, code := run(nil, "bad_validate.up.sql"); code != 1 || !strings.Contains(out, "[validate]") {
		t.Fatalf("lock-unsafe file: exit %d\n%s", code, out)
	}
	if out, code := run([]string{"ALLOW_DESTRUCTIVE_MIGRATION=true"}, "bad_index.up.sql"); code != 1 || !strings.Contains(out, "[index]") {
		t.Fatalf("the destructive label waived a lock rule: exit %d\n%s", code, out)
	}
	if out, code := run(nil, "good_index.up.sql"); code != 0 {
		t.Fatalf("safe file: exit %d\n%s", code, out)
	}
}

// TestMain lets the test binary stand in for the migcheck command, so the
// script test needs no build.
func TestMain(m *testing.M) {
	if os.Getenv("MIGCHECK_AS_MAIN") == "1" {
		os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}
