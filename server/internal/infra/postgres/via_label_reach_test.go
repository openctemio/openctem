package postgres

import (
	"context"
	"database/sql"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
)

// writeReach reads from the catalog which tables and callable functions lead
// to a labeled row: a labeled table; a function that writes such a table or
// calls such a function; a table whose trigger is such a function; and so on
// until nothing new is found.
func writeReach(ctx context.Context, t *testing.T, db *sql.DB) (tables, funcs map[string]bool, dynamic []string) {
	t.Helper()
	type fn struct {
		name, src string
		trigger   bool
	}
	var fns []fn
	rows, err := db.QueryContext(ctx, `SELECT proname::text, prosrc, prorettype = 'trigger'::regtype FROM pg_proc
		WHERE pronamespace = 'public'::regnamespace AND prokind IN ('f', 'p')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var f fn
		if err := rows.Scan(&f.name, &f.src, &f.trigger); err != nil {
			t.Fatal(err)
		}
		f.src = strings.ToLower(sqlCommentRe.ReplaceAllString(f.src, " "))
		fns = append(fns, f)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	triggers := map[string][]string{} // function -> tables
	trows, err := db.QueryContext(ctx, `SELECT p.proname::text, c.relname::text FROM pg_trigger g
		JOIN pg_class c ON c.oid = g.tgrelid JOIN pg_proc p ON p.oid = g.tgfoid WHERE NOT g.tgisinternal`)
	if err != nil {
		t.Fatal(err)
	}
	defer trows.Close()
	for trows.Next() {
		var f, tbl string
		if err := trows.Scan(&f, &tbl); err != nil {
			t.Fatal(err)
		}
		triggers[f] = append(triggers[f], tbl)
	}
	if err := trows.Err(); err != nil {
		t.Fatal(err)
	}
	tables = map[string]bool{"audit_logs": true}
	lrows, err := db.QueryContext(ctx, `SELECT table_name::text FROM information_schema.columns WHERE table_schema = 'public' AND column_name = 'via_id'`)
	if err != nil {
		t.Fatal(err)
	}
	defer lrows.Close()
	for lrows.Next() {
		var n string
		if err := lrows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		tables[n] = true
	}
	if err := lrows.Err(); err != nil {
		t.Fatal(err)
	}
	callRe := regexp.MustCompile(`\b([a-z_][a-z0-9_]*)\s*\(`)
	reached := map[string]bool{}
	for grew := true; grew; {
		grew = false
		for _, f := range fns {
			if reached[f.name] {
				continue
			}
			hit := false
			for _, m := range sqlWriteRe.FindAllStringSubmatch(f.src, -1) {
				hit = hit || tables[m[1]]
			}
			for _, m := range callRe.FindAllStringSubmatch(f.src, -1) {
				hit = hit || (m[1] != f.name && reached[m[1]])
			}
			if !hit {
				continue
			}
			reached[f.name], grew = true, true
			for _, tbl := range triggers[f.name] {
				tables[tbl] = true
			}
		}
	}
	funcs = map[string]bool{}
	for _, f := range fns {
		if reached[f.name] && !f.trigger {
			funcs[f.name] = true
		}
		if dynamicSQLRe.MatchString(f.src) {
			dynamic = append(dynamic, f.name)
		}
	}
	sort.Strings(dynamic)
	return tables, funcs, dynamic
}

func diffSets(t *testing.T, what string, want, got map[string]bool) {
	t.Helper()
	for n := range want {
		if !got[n] {
			t.Errorf("%s (%s) leads to a labeled row but is not in %s (via_label.go): add it, so an AI agent's query on the pool that reaches it is refused", n, definedIn(t, n), what)
		}
	}
	for n := range got {
		if !want[n] {
			t.Errorf("%s lists %s, which leads to no labeled row", what, n)
		}
	}
}

// The tables and functions refused outside a transaction follow the schema,
// however many functions and triggers lie between the statement and the
// labeled row.
func TestViaLabel_GuardFollowsTheSchema(t *testing.T) {
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	db, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tables, funcs, dynamic := writeReach(context.Background(), t, db)
	diffSets(t, "labelGuarded", tables, labelGuarded)
	diffSets(t, "labelGuardedFuncs", funcs, labelGuardedFuncs)
	for _, f := range dynamic {
		if checkedDynamicSQL[f] == "" {
			t.Errorf(uncheckedDynamicSQL, f, definedIn(t, f))
		}
	}
}

// checkedDynamicSQL lists the functions that build SQL at run time, which no
// test can read. Each was checked by hand; the value is why it writes no
// labeled row.
var checkedDynamicSQL = map[string]string{
	"asset_change_events_ensure_partitions": "creates date partitions",
	"dash_asset_day_ensure_partitions":      "creates date partitions",
	"dash_asset_day_maintain":               "creates and drops date partitions",
	"flag_new_out_of_scope_rows": "sets asset_out_of_scope on the findings or exposures its own statement inserted; " +
		"no trigger of that column's update writes a labeled row",
	"refresh_growing_table_stats": "runs ANALYZE on two fixed tables; ANALYZE writes no row and fires no trigger",
}

const uncheckedDynamicSQL = "%s (%s) runs SQL built at run time, which this test cannot read. Check that it writes no labeled row " +
	"(docs/architecture/via-label.md, \"Tables\"), then add it to checkedDynamicSQL with the reason"

var dynamicSQLRe = regexp.MustCompile(`\bexecute\s+(format\s*\(|'|[a-z_])`)

// The same question asked of the migration files, without a database: a pull
// request that brings such a function sees it in its own fast run, not in the
// merge queue.
func TestViaLabel_NewDynamicSQLIsChecked(t *testing.T) {
	fns := migrationFunctions(t)
	for name, f := range fns {
		if dynamicSQLRe.MatchString(f.src) && checkedDynamicSQL[name] == "" {
			t.Errorf(uncheckedDynamicSQL, name, f.file)
		}
	}
	for name := range checkedDynamicSQL {
		if f, ok := fns[name]; !ok || !dynamicSQLRe.MatchString(f.src) {
			t.Errorf("checkedDynamicSQL lists %s, which no migration defines with SQL built at run time", name)
		}
	}
}

type migrationFunction struct{ file, src string }

var (
	createFunctionRe = regexp.MustCompile(`(?is)\bcreate\s+(?:or\s+replace\s+)?(?:function|procedure)\s+(?:public\.)?"?([a-z_][a-z0-9_]*)"?\s*\(`)
	functionBodyRe   = regexp.MustCompile(`(?is)\bas\s+(\$[a-z0-9_]*\$)`)
	dropFunctionRe   = regexp.MustCompile(`(?i)\bdrop\s+(?:function|procedure)\s+(?:if\s+exists\s+)?(?:public\.)?"?([a-z_][a-z0-9_]*)"?`)
	renameFunctionRe = regexp.MustCompile(`(?i)\balter\s+(?:function|procedure)\s+(?:public\.)?"?([a-z_][a-z0-9_]*)"?\s*(?:\([^)]*\))?\s+rename\s+to\s+"?([a-z_][a-z0-9_]*)"?`)
)

// migrationFunctions reads the functions the migrations leave behind, each
// with the file that defined it last.
func migrationFunctions(t *testing.T) map[string]migrationFunction {
	t.Helper()
	files, err := filepath.Glob("../../../migrations/*.up.sql")
	if err != nil || len(files) < 100 {
		t.Fatalf("%d migrations, %v", len(files), err)
	}
	version := func(p string) int {
		v, _, _ := strings.Cut(filepath.Base(p), "_")
		n, err := strconv.Atoi(v)
		if err != nil {
			t.Fatalf("version of %s: %v", p, err)
		}
		return n
	}
	sort.Slice(files, func(i, j int) bool { return version(files[i]) < version(files[j]) })
	out := map[string]migrationFunction{}
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		text := string(b)
		type change struct {
			at    int
			apply func()
		}
		var changes []change
		for _, m := range createFunctionRe.FindAllStringSubmatchIndex(text, -1) {
			name := strings.ToLower(text[m[2]:m[3]])
			tag := functionBodyRe.FindStringSubmatchIndex(text[m[1]:])
			if tag == nil {
				continue
			}
			start := m[1] + tag[1]
			body, _, _ := strings.Cut(text[start:], text[m[1]+tag[2]:m[1]+tag[3]])
			f := migrationFunction{file: "migrations/" + filepath.Base(p), src: strings.ToLower(sqlCommentRe.ReplaceAllString(body, " "))}
			changes = append(changes, change{m[0], func() { out[name] = f }})
		}
		for _, m := range dropFunctionRe.FindAllStringSubmatchIndex(text, -1) {
			name := strings.ToLower(text[m[2]:m[3]])
			changes = append(changes, change{m[0], func() { delete(out, name) }})
		}
		for _, m := range renameFunctionRe.FindAllStringSubmatchIndex(text, -1) {
			from, to := strings.ToLower(text[m[2]:m[3]]), strings.ToLower(text[m[4]:m[5]])
			changes = append(changes, change{m[0], func() {
				if f, ok := out[from]; ok {
					out[to] = f
					delete(out, from)
				}
			}})
		}
		sort.Slice(changes, func(i, j int) bool { return changes[i].at < changes[j].at })
		for _, c := range changes {
			c.apply()
		}
	}
	return out
}

// definedIn names the migration that defines a function, for the messages.
func definedIn(t *testing.T, name string) string {
	t.Helper()
	if f, ok := migrationFunctions(t)[name]; ok {
		return f.file
	}
	return "table, or a function no migration file names"
}

// guardedQuery is a query in the code that writes a guarded table, or calls a
// function that does, on the pool instead of a transaction.
type guardedQuery struct{ at, target string }

// returnsOneString reports whether fn may build the text of a query.
func returnsOneString(fn *ast.FuncDecl) bool {
	if fn.Type.Results == nil || len(fn.Type.Results.List) != 1 || len(fn.Type.Results.List[0].Names) > 1 {
		return false
	}
	id, ok := fn.Type.Results.List[0].Type.(*ast.Ident)
	return ok && id.Name == "string"
}

func guardedQueries(t *testing.T, root string) []guardedQuery {
	t.Helper()
	fset := token.NewFileSet()
	files := map[string][]*ast.File{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		files[filepath.Dir(p)] = append(files[filepath.Dir(p)], f)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var out []guardedQuery
	for _, pkg := range files {
		named := map[string]ast.Node{}
		for _, f := range pkg {
			for _, d := range f.Decls {
				// A function that only builds SQL text and is part of a query.
				if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil && returnsOneString(fn) {
					named[fn.Name.Name] = fn.Body
				}
				g, ok := d.(*ast.GenDecl)
				if !ok {
					continue
				}
				for _, s := range g.Specs {
					if v, ok := s.(*ast.ValueSpec); ok {
						for i, n := range v.Names {
							if i < len(v.Values) {
								named[n.Name] = v.Values[i]
							}
						}
					}
				}
			}
		}
		for _, f := range pkg {
			for _, d := range f.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				local := map[string][]ast.Expr{}
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					if v, ok := n.(*ast.ValueSpec); ok && len(v.Names) == len(v.Values) {
						for i, id := range v.Names {
							local[id.Name] = append(local[id.Name], v.Values[i])
						}
					}
					if a, ok := n.(*ast.AssignStmt); ok && len(a.Lhs) == len(a.Rhs) {
						for i, l := range a.Lhs {
							if id, ok := l.(*ast.Ident); ok {
								local[id.Name] = append(local[id.Name], a.Rhs[i])
							}
						}
					}
					return true
				})
				var text func(e ast.Node, depth int) string
				text = func(e ast.Node, depth int) string {
					var b strings.Builder
					ast.Inspect(e, func(n ast.Node) bool {
						switch x := n.(type) {
						case *ast.BasicLit:
							if x.Kind == token.STRING {
								if s, err := strconv.Unquote(x.Value); err == nil {
									b.WriteString(s + " ")
								}
							}
						case *ast.Ident:
							if depth < 3 {
								for _, v := range local[x.Name] {
									b.WriteString(text(v, depth+1))
								}
								if v, ok := named[x.Name]; ok {
									b.WriteString(text(v, depth+1))
								}
							}
						}
						return true
					})
					return b.String()
				}
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					c, ok := n.(*ast.CallExpr)
					if !ok || len(c.Args) < 2 {
						return true
					}
					sel, ok := c.Fun.(*ast.SelectorExpr)
					if !ok || (sel.Sel.Name != "QueryContext" && sel.Sel.Name != "QueryRowContext") {
						return true
					}
					recv := ""
					switch x := sel.X.(type) {
					case *ast.SelectorExpr:
						recv = x.Sel.Name
					case *ast.Ident:
						recv = x.Name
					}
					if recv != "db" && recv != "DB" {
						return true // a transaction or a connection
					}
					if target := guardedTarget(text(c.Args[1], 0)); target != "" {
						out = append(out, guardedQuery{at: filepath.ToSlash(fset.Position(c.Pos()).Filename) + ":" + fd.Name.Name, target: target})
					}
					return true
				})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].at < out[j].at })
	return out
}

// A query on the pool cannot carry a label, so an AI agent's or API key's is
// refused when it would write a labeled row. No code does that, whoever
// reaches it: it uses DB.WriteRow, DB.WriteRows or a transaction.
func TestViaLabel_NoQueryWritesOutsideATransaction(t *testing.T) {
	for _, q := range guardedQueries(t, "../../../internal") {
		t.Errorf("%s writes %s in a query on the pool: use DB.WriteRow, DB.WriteRows or DB.Transaction", strings.TrimPrefix(q.at, "../../../"), q.target)
	}
}

// The check follows the text of a query to where it is written: in the call, a
// variable, a constant of the function or the package, or functions that build
// it. A read, and a write in a transaction or through DB.WriteRows, is fine.
func TestViaLabel_GuardFindsTheQueryText(t *testing.T) {
	dir := t.TempDir()
	src := "package sample\n\nconst pkg = `DELETE FROM findings`\n" + `
func (r *R) inCall()   { r.db.QueryRowContext(ctx, "INSERT INTO findings (id) VALUES ($1) RETURNING id") }
func (r *R) variable() { q := "UPDATE finding_evidence SET x = 1"; r.db.QueryContext(ctx, q) }
func (r *R) constant() { const q = "UPDATE finding_branch_occurrences SET x = 1"; r.db.QueryContext(ctx, q) }
func (r *R) declared() { var q = "UPDATE findings SET x = 1"; r.db.QueryContext(ctx, q) }
func (r *R) packaged() { r.db.QueryContext(ctx, pkg) }
func (r *R) built()    { q := columns() + "VALUES ($1)"; r.db.QueryContext(ctx, q) }
func (r *R) method()   { r.db.QueryRowContext(ctx, r.upsert()+" RETURNING id") }
func (r *R) upsert() string { return columns() + "VALUES ($1)" }
func columns() string       { return "INSERT INTO findings (id) " }

func (r *R) read()        { r.db.QueryContext(ctx, "SELECT id FROM findings") }
func (r *R) transaction() { tx.QueryContext(ctx, columns()) }
func (r *R) labeled()     { r.db.WriteRows(ctx, columns()) }
`
	if err := os.WriteFile(filepath.Join(dir, "sample.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, q := range guardedQueries(t, dir) {
		got = append(got, q.at[strings.LastIndex(q.at, ":")+1:])
	}
	if want := "built constant declared inCall method packaged variable"; strings.Join(got, " ") != want {
		t.Errorf("found %q, want %q", strings.Join(got, " "), want)
	}
}
