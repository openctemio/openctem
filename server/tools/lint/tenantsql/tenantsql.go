// Package tenantsql finds SQL statements in the Postgres repositories that
// select, update or delete a row of a tenant-scoped table by its primary key
// alone (`WHERE id = $1`, `WHERE id = ANY($1)`) with no `tenant_id`
// predicate.
//
// Such a statement is only safe while every caller checks the tenant after
// the fact. One forgetful handler turns it into a cross-tenant IDOR, so a new
// one must either carry the tenant predicate or be an explicitly named
// platform method (`...Unscoped`, `...ForPlatform`) that the allowlist
// records with a reason.
//
// The check works on the Go source, not on a database:
//
//   - The tenant-scoped tables are the base tables that have a tenant_id
//     column. They are listed in tenant_tables.txt, which a DB-backed test
//     regenerates and checks against the migrated schema.
//   - Each function in the repository package is evaluated statement by
//     statement: string literals, package constants and variables, local
//     variables built with := / = / +=, and fmt.Sprintf formats are folded
//     into the SQL text that reaches the driver.
//   - A statement is flagged when it names a tenant-scoped table as its
//     target, has an `id = $n` / `id = ANY($n)` predicate on that table,
//     and mentions tenant_id nowhere.
package tenantsql

import (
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
)

// Finding is one tenantless statement, keyed by file and function.
type Finding struct {
	File  string // base name, e.g. "integration_repository.go"
	Func  string // "Type.Method" or "func"
	Table string
	Line  int
	SQL   string
}

// Key is the allowlist key: file:Func:table.
func (f Finding) Key() string { return f.File + ":" + f.Func + ":" + f.Table }

var (
	// The statement's target table: the first FROM / UPDATE / DELETE FROM.
	reTarget = regexp.MustCompile(`(?is)\b(?:delete\s+from|update|from)\s+(?:only\s+)?(?:public\.)?"?([a-z_][a-z0-9_]*)"?(?:\s+(?:as\s+)?([a-z_][a-z0-9_]*))?`)
	// An id predicate: optional alias, the bare column `id`, then = $n or = ANY($n).
	reIDPred = regexp.MustCompile(`(?is)(?:\bwhere|\band)\s+(?:([a-z_][a-z0-9_]*)\.)?id\s*=\s*(?:\$\d+|any\s*\(\s*\$\d+)`)
	// A tenant predicate, not a tenant_id in the column list.
	reTenantID = regexp.MustCompile(`(?is)\btenant_id\s*(?:=|<>|!=|\bin\b|\bis\s+(?:not\s+)?(?:distinct\b|null\b))|(?:=|\bin\s*\()\s*(?:[a-z_][a-z0-9_]*\.)?tenant_id\b`)
	reVerbs    = regexp.MustCompile(`(?i)^\s*(?:with\b|select\b|update\b|delete\b)`)
)

// sqlKeywords are words reTarget may capture as an alias that are not one.
var sqlKeywords = map[string]bool{
	"where": true, "set": true, "join": true, "left": true, "inner": true, "right": true,
	"on": true, "using": true, "returning": true, "order": true, "group": true, "limit": true,
	"for": true, "full": true, "cross": true, "natural": true, "lateral": true, "having": true,
	"union": true, "offset": true, "window": true,
}

// LoadTenantTables reads the generated tenant-table list (one table per
// line, # comments allowed).
func LoadTenantTables(path string) (map[string]bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		out[l] = true
	}
	return out, nil
}

// Scan parses every non-test Go file in dir (one package) and returns the tenantless
// statements on tables in tenantTables.
func Scan(dir string, tenantTables map[string]bool) ([]Finding, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return nil, err
		}
		files[p] = f
	}
	globals, funcs := packageStrings(files)
	var out []Finding
	for path, f := range files {
		base := filepath.Base(path)
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
				out = append(out, scanFunc(fset, base, fd, globals, funcs, tenantTables)...)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out, nil
}

// packageStrings collects the package-level constants and variables, and the
// no-argument helpers that return one expression, keyed by name.
func packageStrings(files map[string]*ast.File) (globals, funcs map[string]ast.Expr) {
	globals, funcs = map[string]ast.Expr{}, map[string]ast.Expr{}
	for _, f := range files {
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok {
				if r := singleReturn(fd); r != nil {
					funcs[funcName(fd)] = r
				}
				continue
			}
			gd, ok := d.(*ast.GenDecl)
			if !ok || (gd.Tok != token.CONST && gd.Tok != token.VAR) {
				continue
			}
			for _, s := range gd.Specs {
				vs, ok := s.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, n := range vs.Names {
					if i < len(vs.Values) {
						globals[n.Name] = vs.Values[i]
					}
				}
			}
		}
	}
	return globals, funcs
}

// scanFunc returns the tenantless statements of one function, one per table.
func scanFunc(fset *token.FileSet, file string, fd *ast.FuncDecl, globals, funcs map[string]ast.Expr, tenantTables map[string]bool) []Finding {
	name := funcName(fd)
	ev := &evaluator{globals: globals, funcs: funcs, locals: map[string]string{}}
	if fd.Recv != nil && len(fd.Recv.List) > 0 && len(fd.Recv.List[0].Names) > 0 {
		ev.recv = fd.Recv.List[0].Names[0].Name
		ev.recvType = strings.TrimSuffix(name, "."+fd.Name.Name)
	}
	var out []Finding
	seen := map[string]bool{}
	ev.walk(fd.Body, func(sql string, pos token.Pos) {
		for _, tbl := range tenantless(sql, tenantTables) {
			if seen[tbl] {
				continue
			}
			seen[tbl] = true
			out = append(out, Finding{
				File: file, Func: name, Table: tbl,
				Line: fset.Position(pos).Line, SQL: squash(sql),
			})
		}
	})
	return out
}

// tenantless returns the tenant-scoped tables that sql reads or writes by id
// alone. Every statement scope is judged on its own text: the top-level
// statement and each parenthesised subquery or CTE body. A tenant predicate
// inside a subquery does not protect the outer statement, and the outer
// statement's predicate does not protect a subquery.
func tenantless(sql string, tenantTables map[string]bool) []string {
	var hits []string
	for _, scope := range splitScopes(sql) {
		if !reVerbs.MatchString(scope) || reTenantID.MatchString(scope) {
			continue
		}
		hits = append(hits, scopeHits(scope, tenantTables)...)
	}
	return hits
}

// scopeHits returns the tenant tables a single scope reads or writes by id.
func scopeHits(sql string, tenantTables map[string]bool) []string {
	preds := reIDPred.FindAllStringSubmatch(sql, -1)
	if len(preds) == 0 {
		return nil
	}
	// Map alias -> table for every FROM/UPDATE/DELETE target.
	aliases := map[string]string{}
	var first string
	for _, m := range reTarget.FindAllStringSubmatch(sql, -1) {
		t := strings.ToLower(m[1])
		if first == "" {
			first = t
		}
		aliases[t] = t
		if a := strings.ToLower(m[2]); a != "" && !sqlKeywords[a] {
			aliases[a] = t
		}
	}
	var hits []string
	for _, p := range preds {
		tbl := first
		if a := strings.ToLower(p[1]); a != "" {
			tbl = aliases[a]
		}
		if tbl != "" && tenantTables[tbl] {
			hits = append(hits, tbl)
		}
	}
	return hits
}

var reSubqueryStart = regexp.MustCompile(`(?is)^\s*(?:select|with|update|delete|insert)\b`)

// splitScopes returns the statement's own text (subqueries removed) followed
// by the own text of every parenthesised subquery, each with its nested
// subqueries removed. String literals are blanked first so a parenthesis or a
// keyword inside one cannot change the structure. Parentheses that are not a
// subquery (function calls, ANY($1), IN (...)) stay in the text.
func splitScopes(sql string) []string {
	sql = blankLiterals(sql)
	type frame struct {
		sub bool
		b   strings.Builder
	}
	stack := []*frame{{}}
	var scopes []string
	for i := 0; i < len(sql); i++ {
		c := sql[i]
		top := stack[len(stack)-1]
		switch c {
		case '(':
			stack = append(stack, &frame{sub: reSubqueryStart.MatchString(sql[i+1:])})
		case ')':
			if len(stack) == 1 {
				top.b.WriteByte(c)
				continue
			}
			stack = stack[:len(stack)-1]
			parent := stack[len(stack)-1]
			if top.sub {
				scopes = append(scopes, top.b.String())
				parent.b.WriteByte(' ')
			} else {
				parent.b.WriteByte('(')
				parent.b.WriteString(top.b.String())
				parent.b.WriteByte(')')
			}
		default:
			top.b.WriteByte(c)
		}
	}
	// Unbalanced input: fold whatever is left into the output.
	for len(stack) > 1 {
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if top.sub {
			scopes = append(scopes, top.b.String())
		} else {
			stack[len(stack)-1].b.WriteString(top.b.String())
		}
	}
	return append([]string{stack[0].b.String()}, scopes...)
}

// blankLiterals replaces the content of '...' string literals (with ” as an
// escaped quote) by nothing.
func blankLiterals(s string) string {
	var b strings.Builder
	in := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' {
			if in && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			if !in {
				b.WriteString("''")
			}
			in = !in
			continue
		}
		if !in {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func funcName(fd *ast.FuncDecl) string {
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

func squash(s string) string { return strings.Join(strings.Fields(s), " ") }

// evaluator folds string expressions into the SQL text they produce.
type evaluator struct {
	globals  map[string]ast.Expr
	funcs    map[string]ast.Expr // "Type.method" / "func" -> the one returned expression
	recv     string
	recvType string
	locals   map[string]string
	depth    int
}

// walk visits the statements of body in source order, tracking local string
// variables, and reports every string value that is complete SQL.
func (e *evaluator) walk(body ast.Node, report func(string, token.Pos)) {
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range x.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok || i >= len(x.Rhs) || len(x.Lhs) != len(x.Rhs) {
					continue
				}
				v, ok := e.eval(x.Rhs[i])
				if !ok {
					continue
				}
				if x.Tok == token.ADD_ASSIGN {
					v = e.locals[id.Name] + v
				}
				e.locals[id.Name] = v
				report(v, x.Pos())
			}
		case *ast.ValueSpec:
			for i, id := range x.Names {
				if i < len(x.Values) {
					if v, ok := e.eval(x.Values[i]); ok {
						e.locals[id.Name] = v
						report(v, x.Pos())
					}
				}
			}
		case *ast.CallExpr:
			for _, a := range x.Args {
				if v, ok := e.eval(a); ok {
					report(v, a.Pos())
				}
			}
		case *ast.ReturnStmt:
			for _, r := range x.Results {
				if v, ok := e.eval(r); ok {
					report(v, r.Pos())
				}
			}
		}
		return true
	})
}

// eval returns the string value of expr when it can be folded.
// maxEvalDepth bounds the evaluator's recursion. A long `a + b + c ...`
// chain nests one level per operand, so it must stay well above the longest
// real query; a statement cut off here loses its tenant predicate and is
// reported as tenantless.
const maxEvalDepth = 200

func (e *evaluator) eval(expr ast.Expr) (string, bool) {
	e.depth++
	defer func() { e.depth-- }()
	if e.depth > maxEvalDepth {
		return "", false
	}
	switch x := expr.(type) {
	case *ast.BasicLit:
		if x.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(x.Value)
		if err != nil {
			return "", false
		}
		return s, true
	case *ast.ParenExpr:
		return e.eval(x.X)
	case *ast.BinaryExpr:
		if x.Op != token.ADD {
			return "", false
		}
		l, lok := e.eval(x.X)
		r, rok := e.eval(x.Y)
		if !lok && !rok {
			return "", false
		}
		return l + r, true
	case *ast.Ident:
		if v, ok := e.locals[x.Name]; ok {
			return v, true
		}
		if g, ok := e.globals[x.Name]; ok {
			return e.eval(g)
		}
		return "", false
	case *ast.CallExpr:
		if id, ok := x.Fun.(*ast.Ident); ok && len(x.Args) == 0 {
			if r, ok := e.funcs[id.Name]; ok {
				return e.eval(r)
			}
			return "", false
		}
		sel, ok := x.Fun.(*ast.SelectorExpr)
		if !ok {
			return "", false
		}
		pkg, _ := sel.X.(*ast.Ident)
		if pkg != nil && e.recv != "" && pkg.Name == e.recv && len(x.Args) == 0 {
			if r, ok := e.funcs[e.recvType+"."+sel.Sel.Name]; ok {
				return e.eval(r)
			}
			return "", false
		}
		if pkg == nil || pkg.Name != "fmt" || sel.Sel.Name != "Sprintf" || len(x.Args) == 0 {
			return "", false
		}
		format, ok := e.eval(x.Args[0])
		if !ok {
			return "", false
		}
		args := make([]any, 0, len(x.Args)-1)
		for _, a := range x.Args[1:] {
			v, _ := e.eval(a)
			args = append(args, v)
		}
		return fmt.Sprintf(strings.NewReplacer("%d", "%v", "%q", "%v").Replace(format), args...), true
	}
	return "", false
}

// singleReturn returns the expression of a function whose body is exactly
// `return <expr>` and that takes no parameters (a query-fragment helper).
func singleReturn(fd *ast.FuncDecl) ast.Expr {
	if fd.Body == nil || len(fd.Body.List) != 1 || fd.Type.Params.NumFields() != 0 {
		return nil
	}
	r, ok := fd.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(r.Results) != 1 {
		return nil
	}
	return r.Results[0]
}

// PackageStrings is packageStrings for other checks over the same package
// (tools/lint/nullscan): the package-level strings and query helpers.
func PackageStrings(files map[string]*ast.File) (globals, funcs map[string]ast.Expr) {
	return packageStrings(files)
}

// FuncSQL folds the SQL text one function sends to the driver, as the
// tenantless check sees it, and reports every string value in source order.
func FuncSQL(fd *ast.FuncDecl, globals, funcs map[string]ast.Expr, report func(sql string, pos token.Pos)) {
	if fd.Body == nil {
		return
	}
	ev := &evaluator{globals: globals, funcs: funcs, locals: map[string]string{}}
	if fd.Recv != nil && len(fd.Recv.List) > 0 && len(fd.Recv.List[0].Names) > 0 {
		ev.recv = fd.Recv.List[0].Names[0].Name
		ev.recvType = strings.TrimSuffix(funcName(fd), "."+fd.Name.Name)
	}
	ev.walk(fd.Body, report)
}

// FuncName is the "Type.Method" or "func" key the checks use.
func FuncName(fd *ast.FuncDecl) string { return funcName(fd) }

// systemTenantSQL is the system tenant id as the shared predicates in
// internal/infra/postgres/system_rows.go spell it.
const systemTenantSQL = "'00000000-0000-0000-0000-000000000000'::uuid"

// reSystemBranch finds an OR branch that starts with a platform system flag
// (`OR is_system = true`, `OR (w.is_system_template`, ...).
var reSystemBranch = regexp.MustCompile(`(?i)\bor\s+(?:\(\s*)?(?:[a-z_][a-z0-9_]*\.)?(is_system_template|is_system)\b`)

// FlagOnlySystemBranches returns the OR branches in sql that share a row with
// every tenant because of its system flag without the shared predicate
// (sqlSystemScanProfile / sqlSystemScanWorkflow), which also requires the
// row to be owned by the system tenant. One entry per offending flag.
func FlagOnlySystemBranches(sql string) []string {
	var bad []string
	for _, m := range reSystemBranch.FindAllStringSubmatchIndex(sql, -1) {
		flag := strings.ToLower(sql[m[2]:m[3]])
		// The branch text from the flag's opening parenthesis on.
		rest := strings.ToLower(squash(sql[m[0]:]))
		rest = strings.TrimSpace(rest[len("or"):])
		want := "(" + flag + " and tenant_id = " + systemTenantSQL + ")"
		if !strings.HasPrefix(rest, want) {
			bad = append(bad, flag)
		}
	}
	return bad
}

// ScanSystemBranches parses every non-test Go file in dir and returns the
// statements with a flag-only system branch (Finding.Table holds the flag).
func ScanSystemBranches(dir string) ([]Finding, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return nil, err
		}
		files[p] = f
	}
	globals, funcs := packageStrings(files)
	var out []Finding
	for path, f := range files {
		base := filepath.Base(path)
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			name := funcName(fd)
			seen := map[string]bool{}
			FuncSQL(fd, globals, funcs, func(sql string, pos token.Pos) {
				for _, flag := range FlagOnlySystemBranches(sql) {
					if seen[flag] {
						continue
					}
					seen[flag] = true
					out = append(out, Finding{File: base, Func: name, Table: flag,
						Line: fset.Position(pos).Line, SQL: squash(sql)})
				}
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out, nil
}
