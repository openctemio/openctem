// Package nullscan finds repository reads that scan a column the schema
// allows to be NULL into a Go type that cannot hold NULL (string, bool, a
// number, time.Time, or a named type over one of them).
//
// database/sql refuses such a scan ("converting NULL to string is
// unsupported"), so one row with a NULL in that column fails the whole list
// or read: the endpoint answers 500 for the tenant until someone edits the
// row by hand. Rows like that come from older releases, restores, imports,
// manual fixes and other writers than the API, so a reader must not assume
// the API's own writes are the only ones.
//
// The check works on the Go source plus a list of the schema's nullable
// columns (nullable_columns.txt, regenerated and checked against the
// migrated schema by a DB-backed test):
//
//   - The SQL each function sends to the driver is folded with the same
//     evaluator as tools/lint/tenantsql.
//   - Each Scan call is paired with the SELECT statements of its function
//     whose select list has as many items as the Scan has destinations. A
//     scan helper (a function that scans but builds no SQL itself, such as
//     scanExclusion(row)) is paired with the statements of every caller.
//   - A select item that is a plain column reference (`col`, `t.col`,
//     `t.col::type`) is nullable when the column is nullable in the schema,
//     or when its table is on the outer side of a LEFT/RIGHT/FULL JOIN.
//     COALESCE(...) and other expressions are not judged.
//   - The destination's type comes from go/types: a pointer, sql.Null*, or
//     any type whose pointer implements sql.Scanner can hold NULL.
//
// The check is syntactic about SQL and will miss statements it cannot fold
// or pair (SELECT *, select lists assembled at run time). It catches the
// common shape.
package nullscan

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/openctemio/openctem/server/tools/lint/tenantsql"
)

// spreadColumn is the Column of a Scan whose destinations are one slice.
const spreadColumn = "(destinations passed as a slice)"

// scanMethod is the method that reads a row into its destinations.
const scanMethod = "Scan"

// Finding is one nullable column scanned into a type that cannot hold NULL.
type Finding struct {
	File   string // base name of the file holding the Scan call
	Func   string // "Type.Method" or "func" holding the Scan call
	Column string // "table.column"
	Type   string // the destination's Go type
	Line   int
}

// Key identifies a finding in the baseline, independent of line numbers.
func (f Finding) Key() string { return f.File + ":" + f.Func + ":" + f.Column }

// LoadNullable reads nullable_columns.txt: one "table.column" per line, '#'
// comments.
func LoadNullable(path string) (map[string]bool, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- a path inside this repository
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

// Check loads the package in dir with types and returns its findings.
func Check(dir string, nullable map[string]bool) ([]Finding, error) {
	cfg := &packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedSyntax |
			packages.NeedTypes | packages.NeedTypesInfo,
		Dir: dir,
	}
	pkgs, err := packages.Load(cfg, ".")
	if err != nil {
		return nil, err
	}
	if len(pkgs) != 1 {
		return nil, fmt.Errorf("nullscan: want one package in %s, got %d", dir, len(pkgs))
	}
	p := pkgs[0]
	if len(p.Errors) > 0 {
		return nil, fmt.Errorf("nullscan: %v", p.Errors[0])
	}
	return check(p.Fset, p.Syntax, p.TypesInfo, nullable), nil
}

type scanCall struct {
	call  *ast.CallExpr
	owner *ast.FuncDecl
	zero  bool // a scan through the NULL-as-zero helper
}

type posSQL struct {
	sql string
	pos token.Pos
}

type funcInfo struct {
	decl   *ast.FuncDecl
	file   string
	sql    []string
	all    []posSQL // every folded string, SELECT or not, with its position
	scans  []*ast.CallExpr
	zero   []*ast.CallExpr // scanNullAsZero(row, dest...) / sqlnull.ScanAsZero(row, dest...)
	spread []*ast.CallExpr // x.Scan(dest...): destinations the check cannot type
	calls  []string        // keys of package functions it calls
}

func check(fset *token.FileSet, files []*ast.File, info *types.Info, nullable map[string]bool) []Finding {
	funcs := indexFuncs(fset, files, info)
	var out []Finding
	seen := map[string]bool{}
	for _, fi := range funcs {
		// Destinations passed as one slice cannot be typed here, so any of
		// them may be a string or a number: such a scan goes through
		// scanNullAsZero, which decides per value at run time.
		for _, sc := range fi.spread {
			f := Finding{File: fi.file, Func: tenantsql.FuncName(fi.decl), Column: spreadColumn,
				Type: "[]any", Line: fset.Position(sc.Pos()).Line}
			if !seen[f.Key()] {
				seen[f.Key()] = true
				out = append(out, f)
			}
		}
		if len(fi.sql) == 0 {
			continue
		}
		for _, sc := range scansOf(fi, funcs) {
			owner := funcs[objKey(info.Defs[sc.owner.Name])]
			var found []Finding
			if sc.zero {
				found = judgeZeroScan(sc.call, statementsFor(zeroAsScan(sc.call), fi), nullable)
			} else {
				found = judgeScan(sc, statementsFor(sc.call, fi), nullable, info)
			}
			for _, f := range found {
				f.File, f.Func, f.Line = owner.file, tenantsql.FuncName(sc.owner), fset.Position(sc.call.Pos()).Line
				if !seen[f.Key()] {
					seen[f.Key()] = true
					out = append(out, f)
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out
}

// indexFuncs folds the SQL, the Scan calls and the package calls of every
// function of the package (test files left out).
func indexFuncs(fset *token.FileSet, files []*ast.File, info *types.Info) map[string]*funcInfo {
	byPath := map[string]*ast.File{}
	for _, f := range files {
		name := fset.Position(f.Pos()).Filename
		if !strings.HasSuffix(name, "_test.go") {
			byPath[name] = f
		}
	}
	globals, helpers := tenantsql.PackageStrings(byPath)
	funcs := map[string]*funcInfo{}
	for path, f := range byPath {
		if filepath.Base(path) == "null_scan.go" { // the helper itself
			continue
		}
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
				funcs[objKey(info.Defs[fd.Name])] = indexFunc(fd, filepath.Base(path), globals, helpers, info)
			}
		}
	}
	return funcs
}

func indexFunc(fd *ast.FuncDecl, file string, globals, helpers map[string]ast.Expr, info *types.Info) *funcInfo {
	fi := &funcInfo{decl: fd, file: file}
	seen := map[string]bool{}
	tenantsql.FuncSQL(fd, globals, helpers, func(sql string, pos token.Pos) {
		fi.all = append(fi.all, posSQL{sql, pos})
		if !seen[sql] && looksLikeSelect(sql) {
			seen[sql] = true
			fi.sql = append(fi.sql, sql)
		}
	})
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		ce, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if isZeroScanCall(ce) {
			fi.zero = append(fi.zero, ce)
		}
		if isScanCall(ce, info) {
			if forwardsScan(fd, ce) {
				return true // judged where that method is called
			}
			if ce.Ellipsis.IsValid() {
				fi.spread = append(fi.spread, ce)
			} else {
				fi.scans = append(fi.scans, ce)
			}
		}
		if k := calleeKey(ce, info); k != "" {
			fi.calls = append(fi.calls, k)
		}
		return true
	})
	return fi
}

// forwardsScan: a method Scan(dest ...any) that passes its own destinations on
// (a row wrapper) is the scan itself: its callers name the destinations, and
// each of those calls is judged.
func forwardsScan(fd *ast.FuncDecl, ce *ast.CallExpr) bool {
	if fd.Name.Name != scanMethod || !ce.Ellipsis.IsValid() || len(ce.Args) != 1 || len(fd.Type.Params.List) != 1 {
		return false
	}
	p := fd.Type.Params.List[0]
	arg, ok := ce.Args[0].(*ast.Ident)
	_, variadic := p.Type.(*ast.Ellipsis)
	return ok && variadic && len(p.Names) == 1 && p.Names[0].Name == arg.Name
}

// scansOf returns the Scan calls of fi and of its scan helpers: functions
// that scan but build no SQL of their own, called directly or through one
// more helper.
func scansOf(fi *funcInfo, funcs map[string]*funcInfo) []scanCall {
	scans := make([]scanCall, 0, len(fi.scans)+len(fi.zero))
	for _, s := range fi.scans {
		scans = append(scans, scanCall{s, fi.decl, false})
	}
	for _, s := range fi.zero {
		scans = append(scans, scanCall{s, fi.decl, true})
	}
	visited := map[string]bool{}
	var addHelpers func(keys []string, depth int)
	addHelpers = func(keys []string, depth int) {
		for _, k := range keys {
			h := funcs[k]
			if h == nil || visited[k] || h == fi || len(h.sql) > 0 {
				continue
			}
			visited[k] = true
			for _, s := range h.scans {
				scans = append(scans, scanCall{s, h.decl, false})
			}
			for _, s := range h.zero {
				scans = append(scans, scanCall{s, h.decl, true})
			}
			if depth < 2 {
				addHelpers(h.calls, depth+1)
			}
		}
	}
	addHelpers(fi.calls, 1)
	return scans
}

// zeroAsScan presents helper(row, dest...) as row.Scan(dest...) so the
// statement pairing applies to it.
func zeroAsScan(zc *ast.CallExpr) *ast.CallExpr {
	return &ast.CallExpr{Fun: &ast.SelectorExpr{X: zc.Args[0], Sel: ast.NewIdent(scanMethod)},
		Lparen: zc.Lparen, Args: zc.Args[1:], Rparen: zc.Rparen}
}

// judgeZeroScan returns the nullable gating columns a helper scan reads
// without a stated default.
func judgeZeroScan(zc *ast.CallExpr, stmts []string, nullable map[string]bool) []Finding {
	var out []Finding
	dests := zc.Args[1:]
	for _, sql := range stmts {
		items, from, where := parseSelectWhere(sql)
		if items == nil || len(items) != len(dests) {
			continue
		}
		for _, item := range items {
			col, ok := resolve(item, from, nullable)
			if ok && gatingColumn(col) && !filteredNotNull(item, where) {
				out = append(out, Finding{Column: col, Type: "NULL as zero"})
			}
		}
	}
	return out
}

// judgeScan pairs one Scan with the statements it may read and returns the
// nullable columns it scans into types that cannot hold NULL (File, Func and
// Line are set by the caller).
func judgeScan(sc scanCall, stmts []string, nullable map[string]bool, info *types.Info) []Finding {
	var out []Finding
	for _, sql := range stmts {
		items, from, where := parseSelectWhere(sql)
		if items == nil || len(items) != len(sc.call.Args) {
			continue
		}
		for i, item := range items {
			col, ok := resolve(item, from, nullable)
			if !ok || filteredNotNull(item, where) {
				continue
			}
			if typ, bad := cannotHoldNull(sc.call.Args[i], info); bad {
				out = append(out, Finding{Column: col, Type: typ})
			}
		}
	}
	return out
}

// statementsFor returns the statements a Scan call reads: when its receiver
// is the query call itself (db.QueryRowContext(ctx, q, ...).Scan(...)), only
// the SQL passed to that call; otherwise every SELECT of the function.
func statementsFor(call *ast.CallExpr, fi *funcInfo) []string {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return fi.sql
	}
	q, ok := sel.X.(*ast.CallExpr)
	if !ok {
		return fi.sql
	}
	var own []string
	found := false
	for _, a := range fi.all {
		if a.pos >= q.Lparen && a.pos < q.Rparen {
			found = true
			if looksLikeSelect(a.sql) {
				own = append(own, a.sql)
			}
		}
	}
	if !found {
		return fi.sql
	}
	return own
}

// isZeroScanCall: a scan through the NULL-as-zero helper.
func isZeroScanCall(ce *ast.CallExpr) bool {
	if len(ce.Args) < 2 || ce.Ellipsis.IsValid() {
		return false
	}
	switch f := ce.Fun.(type) {
	case *ast.Ident:
		return f.Name == "scanNullAsZero"
	case *ast.SelectorExpr:
		return f.Sel.Name == "ScanAsZero"
	}
	return false
}

// defaultOff: a flag that grants or enables something reads as off.
const defaultOff = "false"

// GatingDefaults are the nullable columns that decide access, scope or a
// limit, with the value NULL must read as: the one that fails closed. Read
// through the NULL-as-zero helper, NULL would become "", false or 0, which
// for these columns can mean "no limit" or "not excluded". Such a column is
// selected as COALESCE(col, <its default here>), or the schema makes it NOT
// NULL; the check fails on a bare one.
var GatingDefaults = map[string]string{
	"api_keys.rate_limit":                 "1000 (the schema default; 0 would be unlimited)",
	"scope_exclusions.status":             "'active' (the exclusion keeps protecting its target)",
	"scope_targets.status":                "'inactive' (not in scope)",
	"sensor_api_keys.is_active":           defaultOff,
	"tenant_identity_providers.is_active": defaultOff,
	"permissions.is_active":               defaultOff,
	"groups.is_active":                    defaultOff,
	"group_asset_scope_rules.is_active":   defaultOff,
	"group_members.role":                  "'member' (least privilege)",
}

func gatingColumn(col string) bool {
	_, ok := GatingDefaults[col]
	return ok
}

// isScanCall: x.Scan(dest...), or a call through a variable of type
// func(...any) error (a scan helper handed rows.Scan).
func isScanCall(ce *ast.CallExpr, info *types.Info) bool {
	if len(ce.Args) == 0 {
		return false
	}
	switch f := ce.Fun.(type) {
	case *ast.SelectorExpr:
		return f.Sel.Name == scanMethod
	case *ast.Ident:
		v, ok := info.Uses[f].(*types.Var)
		if !ok {
			return false
		}
		sig, ok := v.Type().Underlying().(*types.Signature)
		if !ok || !sig.Variadic() || sig.Params().Len() != 1 || sig.Results().Len() != 1 {
			return false
		}
		sl, ok := sig.Params().At(0).Type().(*types.Slice)
		if !ok {
			return false
		}
		it, ok := sl.Elem().Underlying().(*types.Interface)
		return ok && it.Empty() && sig.Results().At(0).Type().String() == "error"
	}
	return false
}

func objKey(o types.Object) string {
	if o == nil {
		return ""
	}
	if f, ok := o.(*types.Func); ok {
		return f.FullName()
	}
	return o.Name()
}

// calleeKey returns the key of the package function or method ce calls.
func calleeKey(ce *ast.CallExpr, info *types.Info) string {
	var id *ast.Ident
	switch f := ce.Fun.(type) {
	case *ast.Ident:
		id = f
	case *ast.SelectorExpr:
		id = f.Sel
	case *ast.IndexExpr: // generic instantiation
		switch g := f.X.(type) {
		case *ast.Ident:
			id = g
		case *ast.SelectorExpr:
			id = g.Sel
		}
	}
	if id == nil {
		return ""
	}
	fn, ok := info.Uses[id].(*types.Func)
	if !ok {
		return ""
	}
	return fn.Origin().FullName()
}

// cannotHoldNull reports whether the Scan destination arg cannot take NULL,
// and its type.
func cannotHoldNull(arg ast.Expr, info *types.Info) (string, bool) {
	var t types.Type
	if u, ok := arg.(*ast.UnaryExpr); ok && u.Op == token.AND {
		t = info.TypeOf(u.X)
	} else {
		pt, ok := types.Unalias(info.TypeOf(arg)).(*types.Pointer)
		if !ok {
			return "", false
		}
		t = pt.Elem()
	}
	if t == nil {
		return "", false
	}
	t = types.Unalias(t)
	if _, ok := t.Underlying().(*types.Pointer); ok {
		return "", false
	}
	if implementsScanner(t) {
		return "", false
	}
	if n, ok := t.(*types.Named); ok && n.Obj().Pkg() != nil &&
		n.Obj().Pkg().Path() == "time" && n.Obj().Name() == "Time" {
		return "time.Time", true
	}
	if _, ok := t.Underlying().(*types.Basic); ok {
		return types.TypeString(t, func(p *types.Package) string { return p.Name() }), true
	}
	return "", false
}

func implementsScanner(t types.Type) bool {
	ms := types.NewMethodSet(types.NewPointer(t))
	for i := 0; i < ms.Len(); i++ {
		if ms.At(i).Obj().Name() == scanMethod {
			return true
		}
	}
	return false
}

var selectStart = regexp.MustCompile(`(?is)^\s*(SELECT|WITH)\b`)

func looksLikeSelect(sql string) bool { return selectStart.MatchString(sql) }

// fromTable is one table of the statement's top-level FROM clause.
type fromTable struct {
	table    string
	outerNul bool // on the nullable side of an outer join
}

var (
	lineComment = regexp.MustCompile(`--[^\n]*`)
	columnRef   = regexp.MustCompile(`(?i)^(?:([a-z_][a-z0-9_]*)\.)?([a-z_][a-z0-9_]*)(?:::[a-z0-9_ ()\[\]]+)?$`)
	aliasSuffix = regexp.MustCompile(`(?i)\s+(?:AS\s+)?"?[a-z_][a-z0-9_]*"?$`)
	identRe     = regexp.MustCompile(`(?i)^[a-z_][a-z0-9_.]*$`)
)

// sqlKeywords that may follow a table name instead of an alias.
var sqlKeywords = map[string]bool{
	"ON": true, "USING": true, "WHERE": true, kwLeft: true, kwRight: true, kwFull: true,
	kwInner: true, kwCross: true, kwJoin: true, "NATURAL": true, "GROUP": true, "ORDER": true,
	"LIMIT": true, "OFFSET": true, kwFor: true, "HAVING": true, "WINDOW": true, "UNION": true,
	"TABLESAMPLE": true, "LATERAL": true,
}

// parseSelectWhere returns the top-level select list items, the FROM tables
// (keyed by alias and by table name) and the top-level WHERE clause, or nil
// items when the statement cannot be judged.
func parseSelectWhere(sql string) ([]string, map[string]fromTable, string) {
	s := lineComment.ReplaceAllString(sql, " ")
	s = strings.Join(strings.Fields(s), " ")
	sel := topKeyword(s, "SELECT", 0)
	if sel < 0 {
		return nil, nil, ""
	}
	start := sel + len("SELECT")
	fromAt := topKeyword(s, "FROM", start)
	if fromAt < 0 {
		return nil, nil, ""
	}
	list := strings.TrimSpace(s[start:fromAt])
	up := strings.ToUpper(list)
	if strings.HasPrefix(up, "DISTINCT ON") {
		// DISTINCT ON (...) list
		depth, i := 0, len("DISTINCT ON")
		for ; i < len(list); i++ {
			if list[i] == '(' {
				depth++
			} else if list[i] == ')' {
				depth--
				if depth == 0 {
					i++
					break
				}
			}
		}
		list = strings.TrimSpace(list[i:])
	} else if strings.HasPrefix(up, "DISTINCT ") {
		list = strings.TrimSpace(list[len("DISTINCT "):])
	}
	items := splitTop(list, ',')
	for i, it := range items {
		it = strings.TrimSpace(it)
		if it == "*" || strings.HasSuffix(it, ".*") {
			return nil, nil, ""
		}
		items[i] = it
	}
	end := len(s)
	for _, kw := range append([]string{"WHERE"}, clauseEnds...) {
		if k := topKeyword(s, kw, fromAt+4); k >= 0 && k < end {
			end = k
		}
	}
	where := ""
	if w := topKeyword(s, "WHERE", fromAt+4); w >= 0 {
		wend := len(s)
		for _, kw := range clauseEnds {
			if k := topKeyword(s, kw, w+5); k >= 0 && k < wend {
				wend = k
			}
		}
		where = s[w+5 : wend]
	}
	return items, parseFrom(s[fromAt+4 : end]), where
}

// parseFrom maps alias (and bare table name) to the table.
func parseFrom(clause string) map[string]fromTable {
	p := &fromParser{out: map[string]fromTable{}, toks: tokensTop(clause)}
	for p.i = 0; p.i < len(p.toks); p.i++ {
		if p.keyword(strings.ToUpper(p.toks[p.i])) {
			continue
		}
		p.source()
	}
	return p.out
}

// SQL keywords of a FROM clause the parser acts on.
const (
	kwLeft  = "LEFT"
	kwRight = "RIGHT"
	kwFull  = "FULL"
	kwInner = "INNER"
	kwJoin  = "JOIN"
	kwCross = "CROSS"
	kwFor   = "FOR"
)

// clauseEnds are the keywords that end a FROM or WHERE clause.
var clauseEnds = []string{"GROUP", "ORDER", "LIMIT", "OFFSET", "HAVING", "UNION", "EXCEPT", "INTERSECT", kwFor, "WINDOW"}

// fromParser walks the tokens of a FROM clause.
type fromParser struct {
	out       map[string]fromTable
	toks      []string
	i         int
	order     []string
	nextOuter bool
}

// markOuter puts every table seen so far on the nullable side.
func (p *fromParser) markOuter() {
	for _, a := range p.order {
		ft := p.out[a]
		ft.outerNul = true
		p.out[a] = ft
	}
}

// keyword handles a join keyword or condition; false when the token is not one.
func (p *fromParser) keyword(u string) bool {
	switch u {
	case kwLeft:
		p.nextOuter = true
	case kwFull:
		p.nextOuter = true
		p.markOuter()
	case kwRight:
		p.markOuter()
	case kwJoin, ",", kwInner, "OUTER", kwCross, "NATURAL", "LATERAL", "ONLY":
	case "ON", "USING":
		// skip the join condition up to the next join keyword
		for p.i+1 < len(p.toks) {
			switch strings.ToUpper(p.toks[p.i+1]) {
			case kwLeft, kwRight, kwFull, kwInner, kwJoin, kwCross, ",":
				return true
			}
			p.i++
		}
	default:
		return false
	}
	return true
}

// nextIsAlias reports whether the next token names an alias.
func (p *fromParser) nextIsAlias() bool {
	return p.i+1 < len(p.toks) && !sqlKeywords[strings.ToUpper(p.toks[p.i+1])] && p.toks[p.i+1] != ","
}

// source reads a table (with its alias) or skips a subquery or function.
func (p *fromParser) source() {
	defer func() { p.nextOuter = false }()
	tok := p.toks[p.i]
	if strings.HasPrefix(tok, "(") {
		if p.i+1 < len(p.toks) && strings.EqualFold(p.toks[p.i+1], "AS") {
			p.i++
		}
		if p.nextIsAlias() {
			p.i++
		}
		return
	}
	if !identRe.MatchString(tok) {
		return
	}
	table := strings.TrimPrefix(strings.ToLower(tok), "public.")
	if strings.Contains(table, ".") {
		return
	}
	alias := table
	if p.i+1 < len(p.toks) && strings.EqualFold(p.toks[p.i+1], "AS") {
		p.i++
	}
	if p.nextIsAlias() && identRe.MatchString(p.toks[p.i+1]) {
		alias = strings.ToLower(p.toks[p.i+1])
		p.i++
	}
	ft := fromTable{table: table, outerNul: p.nextOuter}
	p.out[alias] = ft
	if alias != table {
		if _, taken := p.out[table]; !taken {
			p.out["\x00"+table] = ft // bare-name lookup only for unqualified columns
		}
	}
	p.order = append(p.order, alias)
}

// resolve returns "table.column" when item is a plain column reference that
// can be NULL.
func resolve(item string, from map[string]fromTable, nullable map[string]bool) (string, bool) {
	item = strings.TrimSpace(item)
	if m := columnRef.FindStringSubmatch(item); m == nil {
		// drop a trailing alias and try again: `t.col AS name`, `t.col name`
		stripped := aliasSuffix.ReplaceAllString(item, "")
		if stripped == item {
			return "", false
		}
		item = stripped
	}
	m := columnRef.FindStringSubmatch(item)
	if m == nil {
		return "", false
	}
	alias, col := strings.ToLower(m[1]), strings.ToLower(m[2])
	if strings.EqualFold(col, "null") || strings.EqualFold(col, "true") || strings.EqualFold(col, "false") {
		return "", false
	}
	if alias != "" {
		ft, ok := from[alias]
		if !ok {
			return "", false
		}
		key := ft.table + "." + col
		if ft.outerNul || nullable[key] {
			return key, true
		}
		return "", false
	}
	// Unqualified: a valid statement has exactly one FROM table with it.
	for _, ft := range from {
		key := ft.table + "." + col
		if nullable[key] {
			return key, true
		}
	}
	return "", false
}

// filteredNotNull: the WHERE clause keeps only rows where the item's column
// has a value (`col IS NOT NULL`, or a comparison on it, which is never true
// for NULL). Only a top-level AND chain is trusted; a clause with OR is not.
func filteredNotNull(item, where string) bool {
	if where == "" || topKeyword(where, "OR", 0) >= 0 {
		return false
	}
	m := columnRef.FindStringSubmatch(strings.TrimSpace(aliasSuffix.ReplaceAllString(strings.TrimSpace(item), "")))
	if m == nil {
		m = columnRef.FindStringSubmatch(strings.TrimSpace(item))
	}
	if m == nil {
		return false
	}
	ref := regexp.QuoteMeta(m[2])
	if m[1] != "" {
		ref = regexp.QuoteMeta(m[1]) + `\.` + ref
	}
	re := regexp.MustCompile(`(?i)(^|[^a-z0-9_.])` + ref + `\s*(IS\s+NOT\s+NULL|(=|<>|!=|<=|>=|<|>)\s*[^=])`)
	return re.MatchString(where)
}

// topKeyword finds kw as a whole word at parenthesis depth 0, outside quotes,
// at or after from.
func topKeyword(s, kw string, from int) int {
	depth := 0
	inQ := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' {
			inQ = !inQ
			continue
		}
		if inQ {
			continue
		}
		switch c {
		case '(':
			depth++
			continue
		case ')':
			depth--
			continue
		}
		if i < from || depth != 0 {
			continue
		}
		if i+len(kw) <= len(s) && strings.EqualFold(s[i:i+len(kw)], kw) &&
			(i == 0 || !isWord(s[i-1])) && (i+len(kw) == len(s) || !isWord(s[i+len(kw)])) {
			return i
		}
	}
	return -1
}

func isWord(c byte) bool {
	return c == '_' || c == '.' || c == '$' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// splitTop splits s on sep at parenthesis depth 0, outside quotes.
func splitTop(s string, sep byte) []string {
	var out []string
	depth, last := 0, 0
	inQ := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\'':
			inQ = !inQ
		case inQ:
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == sep && depth == 0:
			out = append(out, s[last:i])
			last = i + 1
		}
	}
	return append(out, s[last:])
}

// tokensTop splits a FROM clause into words, commas and whole parenthesised
// groups.
func tokensTop(s string) []string {
	var out []string
	for i := 0; i < len(s); {
		switch s[i] {
		case ' ':
			i++
		case ',':
			out = append(out, ",")
			i++
		case '(':
			depth, j := 0, i
			for ; j < len(s); j++ {
				switch s[j] {
				case '(':
					depth++
				case ')':
					depth--
				}
				if s[j] == ')' && depth == 0 {
					j++
					break
				}
			}
			out = append(out, s[i:j])
			i = j
		default:
			j := i
			for j < len(s) && s[j] != ' ' && s[j] != ',' && s[j] != '(' {
				j++
			}
			out = append(out, s[i:j])
			i = j
		}
	}
	return out
}
