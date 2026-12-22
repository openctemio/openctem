package postgres

import (
	"context"
	"database/sql"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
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
	dynRe := regexp.MustCompile(`\bexecute\s+(format\s*\(|'|[a-z_])`)
	for _, f := range fns {
		if reached[f.name] && !f.trigger {
			funcs[f.name] = true
		}
		if dynRe.MatchString(f.src) {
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
			t.Errorf("%s leads to a labeled row but is not in %s", n, what)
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
	// SQL built at run time cannot be read here: each such function was
	// checked by hand (they maintain date partitions and write no labeled row).
	known := map[string]bool{"asset_change_events_ensure_partitions": true, "dash_asset_day_ensure_partitions": true, "dash_asset_day_maintain": true}
	for _, f := range dynamic {
		if !known[f] {
			t.Errorf("%s runs SQL built at run time: check that it writes no labeled row, then list it here", f)
		}
	}
}

// guardedQuery is a query in the code that writes a guarded table, or calls a
// function that does, on the pool instead of a transaction.
type guardedQuery struct{ at, target string }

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
		named := map[string]ast.Expr{}
		for _, f := range pkg {
			for _, d := range f.Decls {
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
