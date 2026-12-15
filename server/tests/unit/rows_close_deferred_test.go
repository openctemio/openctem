package unit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// A result set from Query/QueryContext that is closed with a plain
// rows.Close() and no deferred close holds its connection (and, inside a
// transaction, blocks the next statement) on every path that returns or
// panics before that call. Each such function must also defer the close,
// right after the query; an early explicit Close stays allowed because
// Close is idempotent.
//
// golangci-lint's sqlclosecheck covers this only for code a branch adds;
// this test reads the whole tree.

func rowsCloseRoot() string { return filepath.Join("..", "..") }

// rowsCloseQueryCall reports whether e calls a method named Query,
// QueryContext, Queryx or QueryxContext (not QueryRow*, whose result needs no
// close).
func rowsCloseQueryCall(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	switch sel.Sel.Name {
	case "Query", "QueryContext", "Queryx", "QueryxContext":
		return true
	}
	return false
}

// rowsCloseCallOn reports whether n is a call of v.Close().
func rowsCloseCallOn(n ast.Node, v string) bool {
	call, ok := n.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Close" {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == v
}

// rowsCloseUndeferred returns "file:line var" for every result-set variable
// a function closes without a deferred close.
func rowsCloseUndeferred(path string, f *ast.File, fset *token.FileSet) []string {
	var out []string
	check := func(body *ast.BlockStmt) {
		queried := map[string]token.Pos{}
		plainClose := map[string]bool{}
		deferred := map[string]bool{}
		ast.Inspect(body, func(n ast.Node) bool {
			switch s := n.(type) {
			case *ast.FuncLit:
				return false // checked on its own
			case *ast.AssignStmt:
				if len(s.Rhs) == 1 && len(s.Lhs) >= 1 && rowsCloseQueryCall(s.Rhs[0]) {
					if id, ok := s.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
						if _, seen := queried[id.Name]; !seen {
							queried[id.Name] = s.Pos()
						}
					}
				}
			case *ast.DeferStmt:
				// defer rows.Close() or defer func() { _ = rows.Close() }().
				ast.Inspect(s.Call, func(m ast.Node) bool {
					if call, ok := m.(*ast.CallExpr); ok {
						if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Close" {
							if id, ok := sel.X.(*ast.Ident); ok {
								deferred[id.Name] = true
							}
						}
					}
					return true
				})
				return false
			case *ast.CallExpr:
				if sel, ok := s.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Close" {
					if id, ok := sel.X.(*ast.Ident); ok && rowsCloseCallOn(s, id.Name) {
						plainClose[id.Name] = true
					}
				}
			}
			return true
		})
		for v, pos := range queried {
			if plainClose[v] && !deferred[v] {
				out = append(out, path+":"+strconv.Itoa(fset.Position(pos).Line)+" "+v)
			}
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncDecl:
			if x.Body != nil {
				check(x.Body)
			}
		case *ast.FuncLit:
			check(x.Body)
		}
		return true
	})
	return out
}

func TestRowsCloseIsDeferred(t *testing.T) {
	fset := token.NewFileSet()
	var bad []string
	for _, d := range []string{"internal", "pkg", "cmd"} {
		root := filepath.Join(rowsCloseRoot(), d)
		err := filepath.WalkDir(root, func(p string, de fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if de.IsDir() {
				switch de.Name() {
				case "mocks", "testdata", "vendor":
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			f, perr := parser.ParseFile(fset, p, nil, 0)
			if perr != nil {
				t.Fatalf("parse %s: %v", p, perr)
			}
			rel, _ := filepath.Rel(rowsCloseRoot(), p)
			bad = append(bad, rowsCloseUndeferred(filepath.ToSlash(rel), f, fset)...)
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Errorf("query results closed without a deferred close (add `defer func() { _ = rows.Close() }()` right after the query; in a loop, move the body into a function):\n  %s",
			strings.Join(bad, "\n  "))
	}
}

// TestRowsCloseIsDeferredDetector keeps the detector honest on small samples.
func TestRowsCloseIsDeferredDetector(t *testing.T) {
	cases := map[string]struct {
		src  string
		want int
	}{
		"plain close only": {`package p
func f() error { rows, err := db.QueryContext(ctx, q); if err != nil { return err }; for rows.Next() {}; _ = rows.Close(); return nil }`, 1},
		"deferred close": {`package p
func f() error { rows, err := db.QueryContext(ctx, q); if err != nil { return err }; defer rows.Close(); return nil }`, 0},
		"deferred closure plus early close": {`package p
func f() error { rows, err := tx.Query(q); if err != nil { return err }; defer func() { _ = rows.Close() }(); _ = rows.Close(); return nil }`, 0},
		"returned to caller": {`package p
func f() (*sql.Rows, error) { return db.QueryContext(ctx, q) }`, 0},
		"query row": {`package p
func f() { r := db.QueryRowContext(ctx, q); _ = r }`, 0},
		"loop body in closure": {`package p
func f() { for { if err := func() error { rows, err := db.QueryContext(ctx, q); if err != nil { return err }; defer rows.Close(); return nil }(); err != nil { return } } }`, 0},
	}
	for name, tc := range cases {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "x.go", tc.src, 0)
		if err != nil {
			t.Fatalf("%s: parse: %v", name, err)
		}
		if got := len(rowsCloseUndeferred("x.go", f, fset)); got != tc.want {
			t.Errorf("%s: got %d findings, want %d", name, got, tc.want)
		}
	}
}
