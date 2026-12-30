package tenantsql

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// handlerSQLFile is the shrink-only baseline of SQL run straight from HTTP
// handlers: "file count  reason" per line.
const handlerSQLFile = "handler_sql.txt"

// sqlDriverImports are the packages a handler would need to run SQL itself.
var sqlDriverImports = map[string]bool{
	"database/sql":                    true,
	"github.com/jmoiron/sqlx":         true,
	"github.com/jackc/pgx/v5":         true,
	"github.com/jackc/pgx/v5/pgxpool": true,
}

// sqlCallNames are the database/sql methods that send a statement or open a
// transaction.
var sqlCallNames = map[string]bool{
	"QueryContext": true, "QueryRowContext": true, "ExecContext": true,
	"PrepareContext": true, "BeginTx": true,
	"Query": true, "QueryRow": true, "Exec": true, "Prepare": true, "Begin": true,
}

// HandlerSQLCounts returns, for every non-test file in dir that imports a SQL
// driver package, the number of statement calls it makes. r.URL.Query() is
// not a statement and is not counted.
func HandlerSQLCounts(dir string) (map[string]int, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	fset := token.NewFileSet()
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return nil, err
		}
		usesSQL := false
		for _, im := range f.Imports {
			if path, _ := strconv.Unquote(im.Path.Value); sqlDriverImports[path] {
				usesSQL = true
			}
		}
		if !usesSQL {
			continue
		}
		n := 0
		ast.Inspect(f, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || !sqlCallNames[sel.Sel.Name] {
				return true
			}
			if x, ok := sel.X.(*ast.SelectorExpr); ok && x.Sel.Name == "URL" {
				return true
			}
			n++
			return true
		})
		out[filepath.Base(p)] = n
	}
	return out, nil
}

func loadHandlerSQLBaseline(t *testing.T) map[string]int {
	t.Helper()
	f, err := os.Open(handlerSQLFile)
	if err != nil {
		t.Fatalf("open %s: %v", handlerSQLFile, err)
	}
	defer f.Close()
	out := map[string]int{}
	sc := bufio.NewScanner(f)
	line := 0
	for sc.Scan() {
		line++
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		fields := strings.Fields(l)
		if len(fields) < 3 {
			t.Errorf("%s:%d: want \"file count reason\", got %q", handlerSQLFile, line, l)
			continue
		}
		n, err := strconv.Atoi(fields[1])
		if err != nil {
			t.Errorf("%s:%d: count %q is not a number", handlerSQLFile, line, fields[1])
			continue
		}
		if _, dup := out[fields[0]]; dup {
			t.Errorf("%s:%d: duplicate entry %q", handlerSQLFile, line, fields[0])
		}
		out[fields[0]] = n
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestHandlerSQLOnlyShrinks: SQL belongs in a repository behind a service,
// where the tenant predicate, validation, transactions and domain errors
// live. A handler file that starts running SQL, or runs more statements than
// its baseline, fails; one that runs fewer must lower its baseline, so the
// list only shrinks.
func TestHandlerSQLOnlyShrinks(t *testing.T) {
	got, err := HandlerSQLCounts(handlerDir)
	if err != nil {
		t.Fatal(err)
	}
	want := loadHandlerSQLBaseline(t)
	var bad []string
	for file, n := range got {
		base, ok := want[file]
		switch {
		case !ok && n == 0:
			bad = append(bad, fmt.Sprintf("%s imports a SQL driver package: map repository errors to domain errors instead", file))
		case !ok:
			bad = append(bad, fmt.Sprintf("%s runs SQL directly (%d statement calls): move it into a repository behind the handler's service", file, n))
		case n > base:
			bad = append(bad, fmt.Sprintf("%s: %d statement calls, baseline %d: move the new SQL into a repository", file, n, base))
		case n < base:
			bad = append(bad, fmt.Sprintf("%s: %d statement calls, baseline %d: lower the baseline in %s", file, n, base, handlerSQLFile))
		}
	}
	for file := range want {
		if _, ok := got[file]; !ok {
			bad = append(bad, fmt.Sprintf("%s no longer runs SQL: delete its line from %s", file, handlerSQLFile))
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Errorf("handler SQL ratchet (tools/lint/tenantsql/README.md):\n  %s", strings.Join(bad, "\n  "))
	}
}

// TestNoTenantlessHandlerStatements runs the by-id tenant check over the SQL
// that handlers still run themselves. Handlers get no allowlist and no
// platform-method exception: every by-id statement carries its tenant.
func TestNoTenantlessHandlerStatements(t *testing.T) {
	tables, err := LoadTenantTables(tablesFile)
	if err != nil {
		t.Fatal(err)
	}
	findings, err := Scan(handlerDir, tables)
	if err != nil {
		t.Fatal(err)
	}
	bad := make([]string, 0, len(findings))
	for _, f := range findings {
		bad = append(bad, fmt.Sprintf("%s:%d %s on %s:\n    %s", f.File, f.Line, f.Func, f.Table, f.SQL))
	}
	if len(bad) > 0 {
		t.Errorf("%d handler statement(s) select/update/delete a tenant-scoped row by id with no tenant_id predicate.\n"+
			"Add `AND tenant_id = $n` with the tenant from the authenticated context, and move the statement into a repository.\n\n%s",
			len(bad), strings.Join(bad, "\n"))
	}
}

// The ratchet counter sees the shapes handlers use and ignores r.URL.Query().
func TestHandlerSQLCountsShapes(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"a.go": `package p

import "database/sql"

type H struct{ db *sql.DB }

func (h *H) A(q interface{ Query() any }) {
	h.db.QueryRowContext(nil, "SELECT 1")
	h.db.ExecContext(nil, "DELETE FROM x WHERE tenant_id = $1")
	tx, _ := h.db.BeginTx(nil, nil)
	tx.QueryContext(nil, "SELECT 1")
}
`,
		"b.go": `package p

import "net/http"

func B(r *http.Request) { _ = r.URL.Query().Get("x") }
`,
		"c.go": `package p

import "database/sql"

var _ = sql.ErrNoRows

func C() {}
`,
	}
	for name, src := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := HandlerSQLCounts(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["a.go"] != 4 || got["c.go"] != 0 {
		t.Fatalf("HandlerSQLCounts = %v, want a.go:4 c.go:0 and no b.go", got)
	}
}
