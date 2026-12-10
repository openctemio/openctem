package unit

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The HTTP layer turns a service error into a response through one mapper,
// apierror.FromServiceError / apierror.WriteServiceError
// (docs/architecture/error-responses.md). A handler that maps the shared
// sentinels by hand drifts: one forgets ErrConflict and answers 500, another
// answers every 403 with the same unrelated sentence. A handler that copies
// an error's text into a response sends server-only text to the client.
//
// Rules, per function, in internal/infra/http (non-test files):
//
//	hand-map    errors.Is(x, shared.ErrNotFound | ErrAlreadyExists |
//	            ErrConflict | ErrValidation | ErrInvalidInput | ErrForbidden |
//	            ErrUnauthorized), or shared.IsNotFound / IsAlreadyExists /
//	            IsValidation
//	echo        err.Error() outside a log call and a string comparison
//	plain-text  http.Error: a plain-text body instead of the JSON error shape
//
// Today's findings are a shrink-only baseline
// (testdata/error_mapping_baseline.txt). A line that must stay, such as a
// not-found that means "nothing yet" rather than an error, carries
// "//errmap:ok <reason>" on the line or the line above.

const errMapBaselineFile = "testdata/error_mapping_baseline.txt"

var (
	errMapSentinels = map[string]bool{
		"ErrNotFound": true, "ErrAlreadyExists": true, "ErrConflict": true, "ErrValidation": true,
		"ErrInvalidInput": true, "ErrForbidden": true, "ErrUnauthorized": true,
	}
	errMapSharedPredicates = map[string]bool{"IsNotFound": true, "IsAlreadyExists": true, "IsValidation": true}
	errMapErrName          = regexp.MustCompile(`^(err|e|cause)$|^err[A-Z0-9]\w*$|[a-z]Err$`)
	errMapLogMethods       = map[string]bool{
		"Debug": true, "Info": true, "Warn": true, "Error": true, "DebugContext": true, "InfoContext": true,
		"WarnContext": true, "ErrorContext": true, "Log": true, "LogAttrs": true, "With": true,
		"Printf": true, "Println": true,
	}
	errMapEscape = regexp.MustCompile(`//\s*errmap:ok\s+\S`)
)

type errMapFinding struct {
	Rule, File, Func string
	Line             int
}

func (f errMapFinding) key() string { return f.Rule + " " + f.File + ":" + f.Func }

func errMapScanSource(t *testing.T, rel, src string) []errMapFinding {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, rel, src, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	return errMapScanFile(fset, f, rel, strings.Split(src, "\n"))
}

func errMapScanFile(fset *token.FileSet, f *ast.File, rel string, lines []string) []errMapFinding {
	var out []errMapFinding
	escaped := func(line int) bool {
		for _, l := range []int{line, line - 1} {
			if l >= 1 && l <= len(lines) && errMapEscape.MatchString(lines[l-1]) {
				return true
			}
		}
		return false
	}
	for _, d := range f.Decls {
		fn := "<package>"
		if fd, ok := d.(*ast.FuncDecl); ok {
			fn = errMapFuncName(fd)
		}
		add := func(rule string, n ast.Node) {
			line := fset.Position(n.Pos()).Line
			if !escaped(line) {
				out = append(out, errMapFinding{Rule: rule, File: rel, Func: fn, Line: line})
			}
		}
		// Calls whose arguments may hold err.Error() without it reaching a
		// response: log calls and string comparisons.
		var skip []ast.Node
		inSkipped := func(n ast.Node) bool {
			for _, s := range skip {
				if n.Pos() >= s.Pos() && n.End() <= s.End() {
					return true
				}
			}
			return false
		}
		ast.Inspect(d, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			pkg, name := errMapCallee(call)
			switch {
			case pkg == "errors" && name == "Is" && len(call.Args) == 2:
				if sel, ok := call.Args[1].(*ast.SelectorExpr); ok {
					if id, ok := sel.X.(*ast.Ident); ok && id.Name == "shared" && errMapSentinels[sel.Sel.Name] {
						add("hand-map", call)
					}
				}
			case pkg == "shared" && errMapSharedPredicates[name]:
				add("hand-map", call)
			case pkg == "http" && name == "Error":
				add("plain-text", call)
			case pkg == "strings" || pkg == "errors" || pkg == "slog":
				skip = append(skip, call)
			case name == "Error" && len(call.Args) == 0:
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
					if id, ok := sel.X.(*ast.Ident); ok && errMapErrName.MatchString(id.Name) && !inSkipped(call) {
						add("echo", call)
					}
				}
			case errMapLogMethods[name] && len(call.Args) > 0 && (pkg == "" || pkg == "log"):
				if _, isSel := call.Fun.(*ast.SelectorExpr); isSel {
					skip = append(skip, call)
				}
			}
			return true
		})
	}
	return out
}

// errMapCallee is (package, name) for pkg.Name(...), ("", name) for a
// method call x.y.Name(...) or a local call.
func errMapCallee(c *ast.CallExpr) (string, string) {
	switch fn := c.Fun.(type) {
	case *ast.SelectorExpr:
		if id, ok := fn.X.(*ast.Ident); ok && id.Obj == nil && isErrMapPackage(id.Name) {
			return id.Name, fn.Sel.Name
		}
		return "", fn.Sel.Name
	case *ast.Ident:
		return "", fn.Name
	}
	return "", ""
}

func isErrMapPackage(name string) bool {
	switch name {
	case "errors", "shared", "http", "strings", "apierror", "slog", "fmt", "log":
		return true
	}
	return false
}

func errMapFuncName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return fd.Name.Name
	}
	t := fd.Recv.List[0].Type
	if s, ok := t.(*ast.StarExpr); ok {
		t = s.X
	}
	if ix, ok := t.(*ast.IndexExpr); ok {
		t = ix.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name + "." + fd.Name.Name
	}
	return fd.Name.Name
}

func errMapScanTree(t *testing.T, root string) []errMapFinding {
	t.Helper()
	var out []errMapFinding
	fset := token.NewFileSet()
	dir := filepath.Join(root, "internal", "infra", "http")
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == "testdata" || n == "mocks" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		src, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		f, perr := parser.ParseFile(fset, p, src, parser.ParseComments)
		if perr != nil {
			return perr
		}
		rel, _ := filepath.Rel(root, p)
		out = append(out, errMapScanFile(fset, f, filepath.ToSlash(rel), strings.Split(string(src), "\n"))...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestErrorMappingGuardRules(t *testing.T) {
	src := `package handler
func (h *H) Bad(w http.ResponseWriter, err error) {
	if errors.Is(err, shared.ErrNotFound) {                 // hand-map
		apierror.NotFound("Tool").WriteJSON(w)
	}
	if shared.IsValidation(err) {                           // hand-map
		apierror.BadRequest(err.Error()).WriteJSON(w)       // echo
	}
	msg := err.Error()                                      // echo
	apierror.Conflict(msg).WriteJSON(w)
	http.Error(w, "nope", http.StatusBadRequest)            // plain-text
}
func (h *H) Good(w http.ResponseWriter, err error) {
	h.logger.Error("save failed", "error", err.Error())
	log.Warn("x", "reason", err.Error())
	if strings.Contains(err.Error(), "duplicate") {
		return
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, tool.ErrNotFound) {
		return
	}
	//errmap:ok a missing row means "not set yet", answered as an empty 200
	if errors.Is(err, shared.ErrNotFound) {
		return
	}
	apierror.WriteServiceError(w, h.logger, err, "Tool")
}`
	got := errMapScanSource(t, "internal/infra/http/handler/x.go", src)
	rules := make([]string, 0, len(got))
	for _, f := range got {
		rules = append(rules, fmt.Sprintf("%s@%s", f.Rule, f.Func))
	}
	want := "hand-map@H.Bad,hand-map@H.Bad,echo@H.Bad,echo@H.Bad,plain-text@H.Bad"
	if strings.Join(rules, ",") != want {
		t.Fatalf("rules\n got %s\nwant %s", strings.Join(rules, ","), want)
	}
}

// TestNoNewHandErrorMapping fails on a new hand-mapped sentinel, a new
// err.Error() echo or a plain-text error in the HTTP layer, and on a
// baseline count that is higher than what is left (the baseline only goes
// down). ERRMAP_WRITE_BASELINE=1 rewrites it after a migration lowers it.
func TestNoNewHandErrorMapping(t *testing.T) {
	root := repoRoot(t)
	counts := map[string]int{}
	lines := map[string][]int{}
	for _, f := range errMapScanTree(t, root) {
		counts[f.key()]++
		lines[f.key()] = append(lines[f.key()], f.Line)
	}
	path := filepath.Join(root, "tests", "unit", errMapBaselineFile)
	if os.Getenv("ERRMAP_WRITE_BASELINE") == "1" {
		writeErrMapBaseline(t, path, counts)
		return
	}
	base := loadErrMapBaseline(t, path)
	var grown, stale []string
	for k, n := range counts {
		if n > base[k] {
			grown = append(grown, fmt.Sprintf("%s: %d, baseline %d (lines %v)", k, n, base[k], lines[k]))
		}
	}
	for k, n := range base {
		if counts[k] < n {
			stale = append(stale, fmt.Sprintf("%s %d -> %d", k, n, counts[k]))
		}
	}
	sort.Strings(grown)
	sort.Strings(stale)
	if len(grown) > 0 {
		t.Errorf("hand-made error mapping in the HTTP layer; use apierror.WriteServiceError / FromServiceError "+
			"(docs/architecture/error-responses.md), or mark a deliberate line with //errmap:ok <reason>:\n  %s",
			strings.Join(grown, "\n  "))
	}
	if len(stale) > 0 {
		t.Errorf("the error-mapping baseline only goes down: lower these lines in %s (or run with ERRMAP_WRITE_BASELINE=1):\n  %s",
			errMapBaselineFile, strings.Join(stale, "\n  "))
	}
}

func loadErrMapBaseline(t *testing.T, path string) map[string]int {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	out := map[string]int{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		i := strings.LastIndex(line, " ")
		n, err := strconv.Atoi(line[i+1:])
		if i < 0 || err != nil {
			t.Fatalf("bad baseline line %q", line)
		}
		out[line[:i]] = n
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func writeErrMapBaseline(t *testing.T, path string, counts map[string]int) {
	t.Helper()
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("# Hand-made error mapping left in the HTTP layer, per function: `rule path:Func count`.\n")
	b.WriteString("# Shrink-only: TestNoNewHandErrorMapping fails on a new site and on a count higher than what is left.\n")
	b.WriteString("# Rules are described in error_mapping_guard_test.go.\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "%s %d\n", k, counts[k])
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}
