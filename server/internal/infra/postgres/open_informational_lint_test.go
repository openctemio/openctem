package postgres

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

// openQuestionIdents are the names through which code asks for open findings.
var openQuestionIdents = []string{
	"OpenStatusSQL", "OpenStatuses", "FindingLensOpen", "openFindingStatusClause",
	"openLens", "findingEndpointOpen", "openFindingsSQL", "supportOpenStatuses",
}

// factTables are the precomputed tables that hold open findings per severity.
var factTables = regexp.MustCompile(`\bdash_(asset_state|open_day|asset_day)\b`)

// handWrittenInformationalRE finds a severity list that repeats half of the
// informational definition in SQL.
var handWrittenInformationalRE = regexp.MustCompile(`(?i)severity\s*(?:(?:NOT\s+)?IN\s*\(\s*'(?:info|none)'\s*,\s*'(?:info|none)'\s*\)|(?:<>|!=)\s*'(?:info|none)')`)

// TestOpenFindingQueriesSeparateInformational fails when a declaration asks
// for open findings (or reads the precomputed open figures) and neither
// separates informational findings with vulnerability.InformationalSQL or
// WorkSQL, nor is listed with the reason it does not have to. A stale entry
// fails too, so the list only shrinks.
func TestOpenFindingQueriesSeparateInformational(t *testing.T) {
	apiRoot := filepath.Join("..", "..", "..")
	found := map[string]bool{}
	for _, dir := range []string{"internal", "pkg", "cmd"} {
		err := filepath.WalkDir(filepath.Join(apiRoot, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			rel, _ := filepath.Rel(apiRoot, path)
			rel = filepath.ToSlash(rel)
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			for _, decl := range file.Decls {
				for name, node := range namedDecls(decl) {
					asks, separates := false, false
					ast.Inspect(node, func(n ast.Node) bool {
						switch x := n.(type) {
						case *ast.Ident:
							asks = asks || (slices.Contains(openQuestionIdents, x.Name) && x.Name != name)
							separates = separates || x.Name == "InformationalSQL" || x.Name == "WorkSQL"
						case *ast.BasicLit:
							if x.Kind == token.STRING {
								asks = asks || factTables.MatchString(x.Value)
								if handWrittenInformationalRE.MatchString(x.Value) {
									t.Errorf("%s:%d writes the informational severities by hand: use vulnerability.InformationalSQL or WorkSQL",
										rel, fset.Position(x.Pos()).Line)
								}
							}
						}
						return true
					})
					if asks && !separates {
						found[rel+":"+name] = true
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
	keys := make([]string, 0, len(found))
	for k := range found {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if openWithoutInformational[k] == "" {
			t.Errorf("%s counts or lists open findings without separating informational ones: use "+
				"vulnerability.WorkSQL / InformationalSQL, or add %q to openWithoutInformational with the reason", k, k)
		}
	}
	for k := range openWithoutInformational {
		if !found[k] {
			t.Errorf("stale openWithoutInformational entry %q: remove it", k)
		}
	}
}

// namedDecls gives the functions and package-level values of a declaration by
// name (a method as Type.Name).
func namedDecls(decl ast.Decl) map[string]ast.Node {
	out := map[string]ast.Node{}
	switch d := decl.(type) {
	case *ast.FuncDecl:
		name := d.Name.Name
		if d.Recv != nil && len(d.Recv.List) == 1 {
			typ := d.Recv.List[0].Type
			if star, ok := typ.(*ast.StarExpr); ok {
				typ = star.X
			}
			if id, ok := typ.(*ast.Ident); ok {
				name = id.Name + "." + name
			}
		}
		if d.Body != nil {
			out[name] = d.Body
		}
	case *ast.GenDecl:
		for _, spec := range d.Specs {
			if v, ok := spec.(*ast.ValueSpec); ok && len(v.Names) > 0 {
				out[v.Names[0].Name] = v
			}
		}
	}
	return out
}
