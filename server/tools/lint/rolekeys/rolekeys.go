// Package rolekeys finds Go code that reads a built-in role's key past package
// rolekey (server/docs/specs/role-keys.md). Two roles have an old and a new key
// for a while; code that knows only one of them loses the role on a database, a
// token or a request with the other.
//
// It flags, in the non-test files of a directory tree:
//   - a string literal that is one of the four keys, or quotes one as SQL does;
//   - a validation tag that lists one key of a role without the other;
//   - a conversion of a value to tenant.Role: tenant.ParseRole reads both keys.
//
// The check is syntactic: a key put together at run time is not seen.
package rolekeys

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	tenantPath  = "github.com/openctemio/openctem/server/pkg/domain/tenant"
	rolekeyFile = "pkg/domain/rolekey/"
)

var (
	keys     = []string{"fixer", "remediator", "fix_lead", "remediation_lead"}
	reQuoted = regexp.MustCompile(`'(fixer|remediator|fix_lead|remediation_lead)'`)
	reOneOf  = regexp.MustCompile(`(?:oneof=|enums:")([^",]*(?:,[a-z_]+)*)`)
)

// Finding is one place, with why it was flagged.
type Finding struct {
	File string // relative to the scanned root, slash-separated
	Line int
	Why  string
}

// Scan checks the Go files below root/dirs.
func Scan(root string, dirs ...string) ([]Finding, error) {
	var out []Finding
	for _, dir := range dirs {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if strings.HasPrefix(rel, rolekeyFile) {
				return nil
			}
			found, err := File(rel, path, nil)
			out = append(out, found...)
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// File checks one file; src replaces its content when it is not nil.
func File(name, path string, src any) ([]Finding, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	tenantName := ""
	for _, imp := range f.Imports {
		if p, _ := strconv.Unquote(imp.Path.Value); p == tenantPath {
			tenantName = "tenant"
			if imp.Name != nil {
				tenantName = imp.Name.Name
			}
		}
	}
	var out []Finding
	add := func(n ast.Node, why string) {
		out = append(out, Finding{File: name, Line: fset.Position(n.Pos()).Line, Why: why})
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.ImportSpec:
			return false
		case *ast.BasicLit:
			if n.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(n.Value)
			if err != nil {
				return true
			}
			if slices.Contains(keys, s) || reQuoted.MatchString(s) {
				add(n, "names a role key")
			} else if halfListed(s) {
				add(n, "lists one key of a role without the other")
			}
		case *ast.CallExpr:
			sel, ok := n.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Role" || tenantName == "" || len(n.Args) != 1 {
				return true
			}
			if x, ok := sel.X.(*ast.Ident); ok && x.Name == tenantName {
				add(n, "converts text to a role without tenant.ParseRole")
			}
		}
		return true
	})
	return out, nil
}

func halfListed(tag string) bool {
	for _, m := range reOneOf.FindAllStringSubmatch(tag, -1) {
		words := strings.FieldsFunc(m[1], func(r rune) bool { return r == ' ' || r == ',' })
		for i := 0; i < len(keys); i += 2 {
			if slices.Contains(words, keys[i]) != slices.Contains(words, keys[i+1]) {
				return true
			}
		}
	}
	return false
}
