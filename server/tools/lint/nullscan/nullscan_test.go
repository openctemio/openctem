package nullscan

import (
	"bufio"
	"context"
	"database/sql"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
)

const (
	nullableFile = "nullable_columns.txt"
	baselineFile = "baseline.txt"
	repoDir      = "../../../internal/infra/postgres"
)

// checkedDirs are the packages that read rows: the repositories, and the
// handlers that still run their own SQL.
var checkedDirs = []string{repoDir, "../../../internal/infra/http/handler"}

func loadBaseline(t *testing.T) map[string]bool {
	t.Helper()
	f, err := os.Open(baselineFile)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		out[strings.Fields(l)[0]] = true
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestNoNewNullableScans fails on a nullable column scanned into a type that
// cannot hold NULL that is not in baseline.txt, and on a baseline entry that
// no longer matches anything (the list only shrinks).
// NULLSCAN_UPDATE=1 rewrites the baseline (only to remove fixed entries).
func TestNoNewNullableScans(t *testing.T) {
	nullable, err := LoadNullable(nullableFile)
	if err != nil {
		t.Fatal(err)
	}
	var found []Finding
	for _, dir := range checkedDirs {
		f, err := Check(dir, nullable)
		if err != nil {
			t.Fatal(err)
		}
		found = append(found, f...)
	}
	if os.Getenv("NULLSCAN_UPDATE") == "1" {
		var b strings.Builder
		b.WriteString(baselineHeader)
		for _, f := range found {
			fmt.Fprintf(&b, "%s  %s\n", f.Key(), f.Type)
		}
		if err := os.WriteFile(baselineFile, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	base := loadBaseline(t)
	got := map[string]bool{}
	var fresh []string
	for _, f := range found {
		got[f.Key()] = true
		if !base[f.Key()] {
			fresh = append(fresh, fmt.Sprintf("%s:%d %s scans nullable %s into %s",
				f.File, f.Line, f.Func, f.Column, f.Type))
		}
	}
	var stale []string
	for k := range base {
		if !got[k] {
			stale = append(stale, k)
		}
	}
	sort.Strings(stale)
	if len(fresh) > 0 {
		t.Errorf("a NULL in these columns fails the read with a 500; select COALESCE(col, <default>) "+
			"or scan into a pointer / sql.Null* type:\n  %s", strings.Join(fresh, "\n  "))
	}
	if len(stale) > 0 {
		t.Errorf("%s lists entries that no longer match; remove them:\n  %s", baselineFile, strings.Join(stale, "\n  "))
	}
}

const baselineHeader = `# Nullable columns scanned into a Go type that cannot hold NULL (string, bool,
# a number, time.Time). One NULL row turns the read into a 500.
# Format: file:Func:table.column  destination type
#
# This list only shrinks: TestNoNewNullableScans fails on a new entry AND on an
# entry that no longer matches. Fix an entry by selecting COALESCE(col, <the
# column default>) or scanning into a pointer or sql.Null* type, or by making
# the column NOT NULL in a migration (then regenerate nullable_columns.txt).
`

// TestNullableColumnsMatchSchema keeps nullable_columns.txt equal to the
// nullable columns of the migrated schema's base tables. It needs a
// database; NULLSCAN_UPDATE=1 rewrites the file.
func TestNullableColumnsMatchSchema(t *testing.T) {
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	db, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rows, err := db.QueryContext(ctx, `
		SELECT c.relname || '.' || a.attname
		FROM pg_attribute a
		JOIN pg_class c ON c.oid = a.attrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND NOT c.relispartition
		  AND a.attnum > 0 AND NOT a.attisdropped AND NOT a.attnotnull
		ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var live []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		live = append(live, n)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("NULLSCAN_UPDATE") == "1" {
		body := "# Nullable columns of the public base tables. Generated: NULLSCAN_UPDATE=1 go test ./tools/lint/nullscan -run TestNullableColumnsMatchSchema\n" +
			strings.Join(live, "\n") + "\n"
		if err := os.WriteFile(nullableFile, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := LoadNullable(nullableFile)
	if err != nil {
		t.Fatal(err)
	}
	var missing, extra []string
	got := map[string]bool{}
	for _, n := range live {
		got[n] = true
		if !want[n] {
			missing = append(missing, n)
		}
	}
	for n := range want {
		if !got[n] {
			extra = append(extra, n)
		}
	}
	sort.Strings(extra)
	if len(missing)+len(extra) > 0 {
		t.Fatalf("%s drifted from the schema (regenerate with NULLSCAN_UPDATE=1):\n  missing: %v\n  no longer nullable: %v",
			nullableFile, missing, extra)
	}
}

// TestCheckFindsNullableScans proves the detector on a small package: the
// shapes of the scope exclusion, tool and command reads that answered 500.
func TestCheckFindsNullableScans(t *testing.T) {
	src := `package p

import (
	"database/sql"
	"time"
)

type Status string

type Excl struct {
	Status Status
	Desc   *string
}

const exclSelect = "SELECT id, status, description FROM scope_exclusions"

type R struct{ db *sql.DB }

func (r *R) scanExcl(row interface{ Scan(...any) error }) (*Excl, error) {
	var id string
	e := &Excl{}
	return e, row.Scan(&id, &e.Status, &e.Desc)
}

func (r *R) List(where string) error {
	rows, _ := r.db.Query(exclSelect + where + " ORDER BY id")
	for rows.Next() {
		if _, err := r.scanExcl(rows); err != nil {
			return err
		}
	}
	return nil
}


// A row wrapper that only passes its destinations on is judged at its callers.
type wrapped struct{ row *sql.Row }

func (w wrapped) Scan(dest ...any) error { return w.row.Scan(dest...) }

func (r *R) Spread(extra ...any) error {
	dest := append([]any{new(string)}, extra...)
	return r.db.QueryRow("SELECT name FROM tools").Scan(dest...)
}

func (r *R) Tool() error {
	var name string
	var active bool
	var at time.Time
	var icon sql.NullString
	return r.db.QueryRow("SELECT t.name, t.is_active, c.created_at, COALESCE(c.icon, ''), c.icon FROM tools t LEFT JOIN tool_categories c ON c.id = t.category_id WHERE t.id = $1").
		Scan(&name, &active, &at, &name, &icon)
}
`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "/x/p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}}
	if _, err := (&types.Config{Importer: importer.Default()}).Check("p", fset, []*ast.File{f}, info); err != nil {
		t.Fatal(err)
	}
	nullable := map[string]bool{
		"scope_exclusions.status": true, "scope_exclusions.description": true,
		"tools.is_active": true, "tool_categories.icon": true,
	}
	var got []string
	for _, x := range check(fset, []*ast.File{f}, info, nullable) {
		got = append(got, x.Func+" "+x.Column+" "+x.Type)
	}
	want := []string{
		"R.Spread (destinations passed as a slice) []any", // types decided only at run time
		"R.Tool tool_categories.created_at time.Time",     // outer side of a LEFT JOIN
		"R.Tool tools.is_active bool",
		"R.scanExcl scope_exclusions.status p.Status",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A column that decides access, scope or a limit is not left to the
// NULL-as-zero helper: NULL would read as "", false or 0 (an exclusion that
// stops protecting, an unlimited key). It states its fail-closed default.
func TestCheckFindsBareGatingColumns(t *testing.T) {
	src := `package p

import "database/sql"

type R struct{ db *sql.DB }

func scanNullAsZero(s interface{ Scan(...any) error }, dest ...any) error { return nil }

func (r *R) Bare() error {
	var status string
	var limit int
	return scanNullAsZero(r.db.QueryRow("SELECT e.status, k.rate_limit FROM scope_exclusions e JOIN api_keys k ON k.id = e.id"), &status, &limit)
}

func (r *R) Stated() error {
	var status string
	var limit int
	return scanNullAsZero(r.db.QueryRow("SELECT COALESCE(e.status, 'active'), COALESCE(k.rate_limit, 1000) FROM scope_exclusions e JOIN api_keys k ON k.id = e.id"), &status, &limit)
}
`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "/x/p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}}
	if _, err := (&types.Config{Importer: importer.Default()}).Check("p", fset, []*ast.File{f}, info); err != nil {
		t.Fatal(err)
	}
	nullable := map[string]bool{"scope_exclusions.status": true, "api_keys.rate_limit": true}
	var got []string
	for _, x := range check(fset, []*ast.File{f}, info, nullable) {
		got = append(got, x.Func+" "+x.Column)
	}
	want := "R.Bare api_keys.rate_limit\nR.Bare scope_exclusions.status"
	if strings.Join(got, "\n") != want {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), want)
	}
}
