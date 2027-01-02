// Package sqlvalues finds values written into SQL statement text.
//
// A value belongs in a bound parameter ($1). A value in the text is kept by
// PostgreSQL wherever it keeps statements (its log, pg_stat_activity,
// pg_stat_statements for utility commands), where a parameter is not, and it
// is only as safe as its quoting.
//
// Two shapes are reported:
//
//   - pq.QuoteLiteral with an argument that is not a constant, or used as a
//     function value;
//   - a fmt format that is SQL and has %s or %v inside a single-quoted
//     literal. Every format of internal/infra/postgres counts as SQL; in
//     other packages it must contain an SQL keyword or operator.
//
// Not covered: a literal assembled by concatenation ("'" + v + "'") and a
// format that is not a constant.
package sqlvalues

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/types"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"
)

// Kinds of finding.
const (
	QuotedLiteral = "quote-literal"
	QuotedVerb    = "quoted-verb"
)

// repositoryPath marks the packages whose every format is SQL.
const repositoryPath = "internal/infra/postgres"

// Finding is one value written into statement text.
type Finding struct {
	File string // path relative to the module root
	Func string // the declaration holding it (see funcName)
	Kind string
	Line int
}

// Key identifies a finding in the allowlist, independent of line numbers.
func (f Finding) Key() string { return f.File + " " + f.Func + " " + f.Kind }

// Check loads the packages matching patterns below root (the module
// directory) and returns their findings.
func Check(root string, patterns ...string) ([]Finding, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	pkgs, err := packages.Load(&packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedSyntax |
			packages.NeedTypes | packages.NeedTypesInfo,
		Dir: root,
	}, patterns...)
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, p := range pkgs {
		if len(p.Errors) > 0 {
			return nil, fmt.Errorf("load %s: %v", p.PkgPath, p.Errors[0])
		}
		for _, f := range p.Syntax {
			name, err := filepath.Rel(root, p.Fset.Position(f.Pos()).Filename)
			if err != nil {
				return nil, err
			}
			name = filepath.ToSlash(name)
			for _, d := range f.Decls {
				fn := funcName(d)
				for _, h := range inspect(p.TypesInfo, d, strings.HasPrefix(name, repositoryPath+"/")) {
					out = append(out, Finding{File: name, Func: fn, Kind: h.kind, Line: p.Fset.Position(h.node.Pos()).Line})
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Line < out[j].Line
	})
	return out, nil
}

// funcName names a declaration: "Type.Method", "func", or the first name of a
// package-level var or const block.
func funcName(d ast.Decl) string {
	fd, ok := d.(*ast.FuncDecl)
	if !ok {
		if g, ok := d.(*ast.GenDecl); ok {
			for _, sp := range g.Specs {
				if v, ok := sp.(*ast.ValueSpec); ok && len(v.Names) > 0 {
					return v.Names[0].Name
				}
			}
		}
		return "package"
	}
	if fd.Recv != nil && len(fd.Recv.List) > 0 {
		t := fd.Recv.List[0].Type
		if s, ok := t.(*ast.StarExpr); ok {
			t = s.X
		}
		if id, ok := t.(*ast.Ident); ok {
			return id.Name + "." + fd.Name.Name
		}
	}
	return fd.Name.Name
}

type hit struct {
	node ast.Node
	kind string
}

func inspect(info *types.Info, root ast.Node, repository bool) []hit {
	var out []hit
	called := map[*ast.Ident]bool{}
	ast.Inspect(root, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			id := callee(x)
			if id == nil {
				return true
			}
			obj, ok := info.Uses[id].(*types.Func)
			if !ok || obj.Pkg() == nil {
				return true
			}
			switch {
			case isQuoteLiteral(obj):
				called[id] = true
				if len(x.Args) == 1 && info.Types[x.Args[0]].Value == nil {
					out = append(out, hit{x, QuotedLiteral})
				}
			case obj.Pkg().Path() == "fmt":
				i := formatArg(obj.Name())
				if i < 0 || i >= len(x.Args) {
					return true
				}
				v := info.Types[x.Args[i]].Value
				if v == nil || v.Kind() != constant.String {
					return true
				}
				format := constant.StringVal(v)
				if quotedVerb(format) && (repository || looksLikeSQL(format)) {
					out = append(out, hit{x, QuotedVerb})
				}
			}
		case *ast.Ident:
			// A call is visited before its callee, so this is any other use.
			if obj, ok := info.Uses[x].(*types.Func); ok && isQuoteLiteral(obj) && !called[x] {
				out = append(out, hit{x, QuotedLiteral})
			}
		}
		return true
	})
	return out
}

func callee(c *ast.CallExpr) *ast.Ident {
	switch f := c.Fun.(type) {
	case *ast.Ident:
		return f
	case *ast.SelectorExpr:
		return f.Sel
	}
	return nil
}

func isQuoteLiteral(f *types.Func) bool {
	return f.Name() == "QuoteLiteral" && f.Pkg() != nil && f.Pkg().Path() == "github.com/lib/pq"
}

// formatArg is the index of the format argument, -1 for a function that has
// none or builds an error (an error text is not a statement).
func formatArg(name string) int {
	switch name {
	case "Sprintf":
		return 0
	case "Fprintf", "Appendf":
		return 1
	}
	return -1
}

var verbRE = regexp.MustCompile(`^%[-+# 0]*(\[\d+\])?(\*|\d+)?(\.(\*|\d+)?)?(\[\d+\])?[a-zA-Z%]`)

// quotedVerb reports whether a %s or %v of format sits inside a
// single-quoted literal. SQL comments are skipped.
func quotedVerb(format string) bool {
	quoted := false
	for i := 0; i < len(format); i++ {
		switch {
		case !quoted && strings.HasPrefix(format[i:], "--"):
			n := strings.IndexByte(format[i:], '\n')
			if n < 0 {
				return false
			}
			i += n
		case format[i] == '\'':
			quoted = !quoted
		case format[i] == '%':
			verb := verbRE.FindString(format[i:])
			if verb == "" {
				continue
			}
			if quoted && (verb[len(verb)-1] == 's' || verb[len(verb)-1] == 'v') {
				return true
			}
			i += len(verb) - 1
		}
	}
	return false
}

var sqlRE = regexp.MustCompile(`\b(SELECT|INSERT INTO|UPDATE|DELETE FROM|FROM|WHERE|AND|OR|IN|CASE|WHEN|THEN|ANY|ARRAY|EXISTS)\b|::|->|#>>|= '`)

func looksLikeSQL(format string) bool { return sqlRE.MatchString(format) }
