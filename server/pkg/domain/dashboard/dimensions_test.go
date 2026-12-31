package dashboard

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
)

// Every dimension says whether its values name a group: a new one without an
// entry is refused here.
func TestEveryDimensionSaysWhetherItNamesAGroup(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	declared := map[Dimension]bool{}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), e.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			spec, ok := n.(*ast.ValueSpec)
			if !ok {
				return true
			}
			if typ, ok := spec.Type.(*ast.Ident); !ok || typ.Name != "Dimension" {
				return true
			}
			for _, v := range spec.Values {
				lit, ok := v.(*ast.BasicLit)
				if !ok {
					t.Fatalf("%s: a dimension is not a plain string", e.Name())
				}
				s, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatal(err)
				}
				declared[Dimension(s)] = true
			}
			return true
		})
	}
	if len(declared) == 0 {
		t.Fatal("no dimension found")
	}
	for d := range declared {
		if _, ok := dimensionNamesGroup[d]; !ok {
			t.Errorf("dimension %q does not say whether it names a group (dimensionNamesGroup)", d)
		}
	}
	for d := range dimensionNamesGroup {
		if !declared[d] {
			t.Errorf("dimensionNamesGroup has %q, which is no dimension", d)
		}
	}
}

func TestDimensionNamesGroup(t *testing.T) {
	for d, want := range map[Dimension]bool{
		DimSource: true, DimAssetGroup: true,
		DimSeverity: false, DimPriorityClass: false, DimSLAState: false, DimAgeBand: false,
		DimKEV: false, DimReachable: false,
		// Unknown: treated as naming a group.
		"team": true,
	} {
		if got := d.NamesGroup(); got != want {
			t.Errorf("%s names a group = %v, want %v", d, got, want)
		}
	}
}
