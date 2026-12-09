package safego

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// goStatementAllowlist lists the go statements that still start a goroutine
// without this package: "path:function count reason". The list only shrinks.
// A new go statement fails TestGoStatementsUseSafego; so does an entry whose
// count is higher than the code (lower it or delete the line).
const goStatementAllowlist = "testdata/go_statement_allowlist.txt"

// TestGoStatementsUseSafego fails on a go statement outside this package that
// the allowlist does not hold. A goroutine without a recover ends the whole
// process when it panics: start background work with Go, and wrap each tick
// of a long-lived loop in Run.
func TestGoStatementsUseSafego(t *testing.T) {
	sites := goStatementSites(t, serverRoot(t))
	if len(sites) == 0 {
		t.Fatal("found no go statement at all: the walk is broken")
	}
	allowed := readGoStatementAllowlist(t)

	var added, stale []string
	for key, n := range sites {
		if n > allowed[key] {
			added = append(added, fmt.Sprintf("%s (%d in the code, %d allowed)", key, n, allowed[key]))
		}
	}
	for key, n := range allowed {
		if sites[key] < n {
			stale = append(stale, fmt.Sprintf("%s (%d allowed, %d in the code)", key, n, sites[key]))
		}
	}
	sort.Strings(added)
	sort.Strings(stale)
	if len(added) > 0 {
		t.Errorf("go statement outside safego: use safego.Go for one-shot work and safego.Run per tick of a loop "+
			"(a panic in a bare goroutine ends the process). The allowlist %s only shrinks:\n  %s",
			goStatementAllowlist, strings.Join(added, "\n  "))
	}
	if len(stale) > 0 {
		t.Errorf("the allowlist %s holds more than the code: lower the count or delete the line (it only shrinks):\n  %s",
			goStatementAllowlist, strings.Join(stale, "\n  "))
	}
}

// TestGoStatementGuardSeesASite proves the walker reports a go statement
// with the key the allowlist uses, for a method, a function and a closure in
// a package-level variable.
func TestGoStatementGuardSeesASite(t *testing.T) {
	dir := t.TempDir()
	src := `package p
type T struct{}
func (t *T) Start() { go t.loop(); go func() {}() }
func (t *T) loop() {}
func helper() { go helper() }
var start = func() { go helper() }
`
	if err := os.WriteFile(filepath.Join(dir, "p.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	got := goStatementSites(t, dir)
	want := map[string]int{"p.go:T.Start": 2, "p.go:helper": 1, "p.go:start": 1}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("sites = %v, want %v", got, want)
	}
}

// serverRoot is the module root (the directory holding go.mod).
func serverRoot(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the test directory")
		}
		dir = parent
	}
}

// goStatementSites counts the go statements of every non-test Go file under
// root, keyed "path:function" (path relative to root; function is the
// enclosing declaration: Type.Method, a function name, or the name of the
// package-level variable that holds the closure). This package is skipped.
func goStatementSites(t *testing.T, root string) map[string]int {
	t.Helper()
	fset := token.NewFileSet()
	sites := map[string]int{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			switch d.Name() {
			case "vendor", "node_modules", "testdata", ".git":
				return filepath.SkipDir
			}
			if rel == "internal/safego" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, decl := range f.Decls {
			name := declName(decl)
			ast.Inspect(decl, func(n ast.Node) bool {
				if _, ok := n.(*ast.GoStmt); ok {
					sites[rel+":"+name]++
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return sites
}

func declName(decl ast.Decl) string {
	switch d := decl.(type) {
	case *ast.FuncDecl:
		if d.Recv == nil || len(d.Recv.List) == 0 {
			return d.Name.Name
		}
		return recvTypeName(d.Recv.List[0].Type) + "." + d.Name.Name
	case *ast.GenDecl:
		for _, spec := range d.Specs {
			if vs, ok := spec.(*ast.ValueSpec); ok && len(vs.Names) > 0 {
				return vs.Names[0].Name
			}
		}
	}
	return "_"
}

func recvTypeName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.StarExpr:
		return recvTypeName(x.X)
	case *ast.IndexExpr:
		return recvTypeName(x.X)
	case *ast.IndexListExpr:
		return recvTypeName(x.X)
	case *ast.Ident:
		return x.Name
	}
	return "_"
}

// readGoStatementAllowlist parses "path:function count reason" lines; a line
// without a count or a reason fails the test.
func readGoStatementAllowlist(t *testing.T) map[string]int {
	t.Helper()
	f, err := os.Open(goStatementAllowlist)
	if err != nil {
		t.Fatalf("read %s: %v", goStatementAllowlist, err)
	}
	defer f.Close()
	out := map[string]int{}
	sc := bufio.NewScanner(f)
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		fields := strings.Fields(text)
		if len(fields) < 3 {
			t.Errorf("%s:%d: want \"path:function count reason\", got %q", goStatementAllowlist, line, text)
			continue
		}
		n, err := strconv.Atoi(fields[1])
		if err != nil || n < 1 {
			t.Errorf("%s:%d: count %q is not a positive number", goStatementAllowlist, line, fields[1])
			continue
		}
		if _, dup := out[fields[0]]; dup {
			t.Errorf("%s:%d: %s is listed twice", goStatementAllowlist, line, fields[0])
		}
		out[fields[0]] = n
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}
