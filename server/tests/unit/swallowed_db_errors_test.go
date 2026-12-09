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

// Two shapes of a database error that is lost without a trace:
//
//   - a `for rows.Next()` loop over a query result whose function never calls
//     rows.Err(): a read that breaks part way (a dropped connection, a
//     cancelled context, a row that fails to decode in the driver) ends the
//     loop early and the caller gets a short list as if it were complete;
//   - `_ = x.repo.Method(...)` in an application service: a write on a failure
//     path (mark a run failed, release a reservation, roll back a partial
//     create, revoke a grant) whose error is dropped, so the record stays in
//     its old state and nobody is told.
//
// golangci-lint's rowserrcheck covers the first shape only for code a branch
// adds, and misses loops whose rows are also handed to a scan helper; this
// test reads the whole tree.

// swallowRoot is the server module directory, seen from tests/unit.
func swallowRoot() string { return filepath.Join("..", "..") }

// walkServerGo calls fn for every non-test Go file under the given server
// directories, skipping generated mocks and test data.
func walkServerGo(t *testing.T, dirs []string, fn func(path string, f *ast.File, fset *token.FileSet)) {
	t.Helper()
	fset := token.NewFileSet()
	for _, d := range dirs {
		root := filepath.Join(swallowRoot(), d)
		err := filepath.WalkDir(root, func(p string, de fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if de.IsDir() {
				switch de.Name() {
				case "mocks", "testdata", "vendor", "pb":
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
			rel, _ := filepath.Rel(swallowRoot(), p)
			fn(filepath.ToSlash(rel), f, fset)
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
}

// funcBodies calls fn with the body and parameter list of every function and
// function literal in f; a literal is analysed on its own, not as part of the
// function that contains it.
func funcBodies(f *ast.File, fn func(params *ast.FieldList, body *ast.BlockStmt)) {
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncDecl:
			if x.Body != nil {
				fn(x.Type.Params, x.Body)
			}
		case *ast.FuncLit:
			fn(x.Type.Params, x.Body)
		}
		return true
	})
}

// inspectOwn walks body without entering nested function literals.
func inspectOwn(body *ast.BlockStmt, fn func(ast.Node)) {
	ast.Inspect(body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		if n != nil {
			fn(n)
		}
		return true
	})
}

// unchecked returns "file:line var" for every rows loop in the file whose
// function does not call Err on the same variable.
func uncheckedRowsLoops(path string, f *ast.File, fset *token.FileSet) []string {
	var out []string
	funcBodies(f, func(params *ast.FieldList, body *ast.BlockStmt) {
		// Variables that hold a result set: assigned from a Query* call, or a
		// parameter whose type name mentions Rows.
		rowsVars := map[string]bool{}
		if params != nil {
			for _, p := range params.List {
				if strings.Contains(exprText(p.Type), "Rows") {
					for _, n := range p.Names {
						rowsVars[n.Name] = true
					}
				}
			}
		}
		loops := map[string]token.Pos{}
		errChecked := map[string]bool{}
		inspectOwn(body, func(n ast.Node) {
			switch s := n.(type) {
			case *ast.AssignStmt:
				if len(s.Rhs) != 1 || len(s.Lhs) == 0 {
					return
				}
				if call, ok := s.Rhs[0].(*ast.CallExpr); ok {
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok &&
						strings.HasPrefix(sel.Sel.Name, "Query") && !strings.HasPrefix(sel.Sel.Name, "QueryRow") {
						if id, ok := s.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
							rowsVars[id.Name] = true
						}
					}
				}
			case *ast.ForStmt:
				call, ok := s.Cond.(*ast.CallExpr)
				if !ok || len(call.Args) != 0 {
					return
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Next" {
					return
				}
				if id, ok := sel.X.(*ast.Ident); ok {
					if _, seen := loops[id.Name]; !seen {
						loops[id.Name] = s.Pos()
					}
				}
			case *ast.SelectorExpr:
				if s.Sel.Name == "Err" {
					if id, ok := s.X.(*ast.Ident); ok {
						errChecked[id.Name] = true
					}
				}
			}
		})
		for name, pos := range loops {
			if rowsVars[name] && !errChecked[name] {
				out = append(out, path+":"+strconv.Itoa(fset.Position(pos).Line)+" "+name)
			}
		}
	})
	return out
}

// droppedStoreWrites returns "file:line call" for every `_ = x.<repo|store
// field>.Method(...)` statement in the file.
func droppedStoreWrites(path string, f *ast.File, fset *token.FileSet) []string {
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		s, ok := n.(*ast.AssignStmt)
		if !ok || len(s.Lhs) != 1 || len(s.Rhs) != 1 {
			return true
		}
		if id, ok := s.Lhs[0].(*ast.Ident); !ok || id.Name != "_" {
			return true
		}
		call, ok := s.Rhs[0].(*ast.CallExpr)
		if !ok {
			return true
		}
		method, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		field, ok := method.X.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		name := strings.ToLower(field.Sel.Name)
		if strings.Contains(name, "repo") || strings.Contains(name, "store") || name == "reports" {
			out = append(out, path+":"+strconv.Itoa(fset.Position(s.Pos()).Line)+" "+exprText(call.Fun))
		}
		return true
	})
	return out
}

func exprText(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.StarExpr:
		return "*" + exprText(x.X)
	case *ast.SelectorExpr:
		return exprText(x.X) + "." + x.Sel.Name
	default:
		return ""
	}
}

func TestRowsLoopsCheckErr(t *testing.T) {
	var bad []string
	walkServerGo(t, []string{"internal", "pkg", "cmd"}, func(path string, f *ast.File, fset *token.FileSet) {
		bad = append(bad, uncheckedRowsLoops(path, f, fset)...)
	})
	sort.Strings(bad)
	for _, b := range bad {
		t.Errorf("%s: for loop over rows without a rows.Err() check in the same function; a broken read returns a short list as if complete", b)
	}
}

func TestStoreWriteErrorsNotDropped(t *testing.T) {
	var bad []string
	walkServerGo(t, []string{"internal/app"}, func(path string, f *ast.File, fset *token.FileSet) {
		bad = append(bad, droppedStoreWrites(path, f, fset)...)
	})
	sort.Strings(bad)
	for _, b := range bad {
		t.Errorf("%s: the error of a repository write is dropped with `_ =`; return it (errors.Join with the original error on a failure path) or log it with context", b)
	}
}

// The detectors find the shapes they are meant to find.
func TestSwallowedDBErrorDetectors(t *testing.T) {
	src := `package x
func a(ctx context.Context) ([]int, error) {
	rows, err := db.QueryContext(ctx, "q")
	if err != nil { return nil, err }
	for rows.Next() {}
	return nil, nil
}
func b(ctx context.Context) error {
	rows, _ := db.QueryContext(ctx, "q")
	for rows.Next() {}
	return rows.Err()
}
func c(rows *sql.Rows) { for rows.Next() {} }
func d(m reflect.Value) { it := m.MapRange(); for it.Next() {} }
func e(ctx context.Context) error {
	_ = s.runRepo.Update(ctx, run)
	_ = s.store.Save(ctx, x)
	_ = s.helper.Do(ctx)
	return nil
}
`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "x.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	loops := uncheckedRowsLoops("x.go", f, fset)
	sort.Strings(loops)
	if want := []string{"x.go:13 rows", "x.go:5 rows"}; strings.Join(loops, ",") != strings.Join(want, ",") {
		t.Errorf("rows loops = %v, want %v", loops, want)
	}
	writes := droppedStoreWrites("x.go", f, fset)
	if want := []string{"x.go:16 s.runRepo.Update", "x.go:17 s.store.Save"}; strings.Join(writes, ",") != strings.Join(want, ",") {
		t.Errorf("dropped writes = %v, want %v", writes, want)
	}
}
