package postgres

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Out of scope hides findings and exposures everywhere people work, so every
// read of them must say how it treats rows of out-of-scope assets
// (docs/architecture/out-of-scope.md). A read says so in one of three ways:
//
//   - its SQL uses the flag (asset_out_of_scope) in the same function;
//   - it compiles a filter through vulnerability.WithFindingDefaults;
//   - testdata/out_of_scope_surfaces.txt names it with the reason it does not
//     leave them out ("pending" while a list or figure still has to).
//
// A new query fails this test until it does one of them; a line of the file
// that no longer matches fails too, so the file only says what is true.
const surfacesFile = "testdata/out_of_scope_surfaces.txt"

// The same rule for assets: every count of them, and every read through the
// inventory's filter, uses the flag, takes assetlist.WithAssetDefaults, or is
// named here.
const assetSurfacesFile = "testdata/out_of_scope_asset_surfaces.txt"

var (
	findingReadRE  = regexp.MustCompile(`(?i)\b(?:FROM|JOIN)\s+(?:findings|exposure_events)\b`)
	usesFlagRE     = regexp.MustCompile(`asset_out_of_scope|WithFindingDefaults|out_of_scope_kind|\bfindingWhere\(`) // findingWhere: the dashboards' shared predicate, which has the flag
	compilesReadRE = regexp.MustCompile(`filterspec\.Compile\w*\((?:[^()]|\([^()]*\))*vulnerability\.FindingFieldsF?\b`)
)

var (
	assetCountRE    = regexp.MustCompile(`(?is)\bcount\(.*\bFROM\s+assets\b|\bFROM\s+assets\b.*\bcount\(`)
	assetCompilesRE = regexp.MustCompile(`filterspec\.Compile\w*\([^\n]*`)
	assetFlagRE     = regexp.MustCompile(`out_of_scope_kind|WithAssetDefaults|\bassetWhere\(|\bscopeAndAttributionSQL\(|\boutOfScopeAssetsSQL\(|\baggregateStatsWhere\(`)
)

func readsFindingsSQL(text string) bool {
	return findingReadRE.MatchString(text) || compilesReadRE.MatchString(text)
}

func readsAssetsSQL(text string) bool {
	return assetCountRE.MatchString(text) ||
		slices.ContainsFunc(assetCompilesRE.FindAllString(text, -1), func(c string) bool { return strings.Contains(c, "assetlist.Fields") })
}

// surfaceDecls returns the top-level declarations of file that read what
// reads says, as name -> whether the declaration honors the flag.
func surfaceDecls(t *testing.T, path string, reads func(string) bool, flag *regexp.Regexp) map[string]bool {
	t.Helper()
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reads(string(src)) {
		return nil
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	add := func(name string, n ast.Node) {
		text := string(src[fset.Position(n.Pos()).Offset:fset.Position(n.End()).Offset])
		if reads(text) {
			out[name] = flag.MatchString(text)
		}
	}
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			name := d.Name.Name
			if d.Recv != nil && len(d.Recv.List) == 1 {
				typ := d.Recv.List[0].Type
				if s, ok := typ.(*ast.StarExpr); ok {
					typ = s.X
				}
				if id, ok := typ.(*ast.Ident); ok {
					name = id.Name + "." + name
				}
			}
			add(name, d)
		case *ast.GenDecl:
			for _, s := range d.Specs {
				if v, ok := s.(*ast.ValueSpec); ok {
					add(v.Names[0].Name, v)
				}
			}
		}
	}
	return out
}

func TestFindingReadsDeclareOutOfScope(t *testing.T) {
	checkSurfaces(t, surfacesFile, readsFindingsSQL, usesFlagRE,
		"reads findings or exposures and does not say what it does with those of out-of-scope assets: "+
			"leave them out (AND NOT f.asset_out_of_scope, or vulnerability.WithFindingDefaults for a filter)")
}

func TestAssetReadsDeclareOutOfScope(t *testing.T) {
	checkSurfaces(t, assetSurfacesFile, readsAssetsSQL, assetFlagRE,
		"counts or lists assets and does not say what it does with those out of scope: "+
			"leave them out (AND NOT out_of_scope_hides(a.out_of_scope_kind), or assetlist.WithAssetDefaults for a filter)")
}

func checkSurfaces(t *testing.T, surfacesFile string, reads func(string) bool, flag *regexp.Regexp, advice string) {
	t.Helper()
	root := filepath.Join("..", "..", "..")
	listed := map[string]string{}
	raw, err := os.ReadFile(surfacesFile)
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(string(raw), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, reason, ok := strings.Cut(line, "\t")
		if !ok || strings.TrimSpace(reason) == "" {
			t.Fatalf("%s:%d: want <file>:<declaration><tab><reason>", surfacesFile, i+1)
		}
		listed[key] = reason
	}
	seen := map[string]bool{}
	var missing []string
	for _, dir := range []string{"internal", "pkg", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			for name, honors := range surfaceDecls(t, path, reads, flag) {
				key := filepath.ToSlash(rel) + ":" + name
				_, isListed := listed[key]
				switch {
				case honors && isListed:
					t.Errorf("%s now uses the flag: remove its line from %s", key, surfacesFile)
				case !honors && !isListed:
					missing = append(missing, key)
				}
				seen[key] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	slices.Sort(missing)
	if dir := os.Getenv("OUT_OF_SCOPE_SURFACES_MISSING"); dir != "" { // to start a review of many at once
		if err := os.WriteFile(filepath.Join(dir, filepath.Base(surfacesFile)), []byte(strings.Join(missing, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, key := range missing {
		t.Errorf("%s %s, or name it in %s with the reason", key, advice, surfacesFile)
	}
	for key := range listed {
		if !seen[key] {
			t.Errorf("stale line in %s: %s", surfacesFile, key)
		}
	}
}

// The scan sees what it must see.
func TestSurfaceScan(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.go")
	if err := os.WriteFile(path, []byte("package x\n"+
		"func (r *Repo) hides() { q(`SELECT 1 FROM findings f WHERE NOT f.asset_out_of_scope`) }\n"+
		"func shows() { q(`SELECT 1 FROM assets a\n  JOIN findings f ON true`) }\n"+
		"func compiles() { filterspec.Compile(spec, vulnerability.FindingFields, actor) }\n"+
		"var exposures = `select 1 from exposure_events`\n"+
		"func other() { q(`SELECT 1 FROM findings_archive`) }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := surfaceDecls(t, path, readsFindingsSQL, usesFlagRE)
	want := map[string]bool{"Repo.hides": true, "shows": false, "compiles": false, "exposures": false}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if g, ok := got[k]; !ok || g != v {
			t.Errorf("%s: got %v (%v), want %v", k, g, ok, v)
		}
	}
}

func TestAssetSurfaceScan(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.go")
	if err := os.WriteFile(path, []byte("package x\n"+
		"func hides() { q(`SELECT count(*) FROM assets a WHERE NOT out_of_scope_hides(a.out_of_scope_kind)`) }\n"+
		"func counts() { q(`SELECT count(*)\n  FROM assets a`) }\n"+
		"func one() { q(`SELECT name FROM assets WHERE id = $1`) }\n"+
		"func compiles() { filterspec.Compile(spec, assetlist.FieldsFor(assetlist.MonitoringScanned(scanned)), actor) }\n"+
		"func lists() { filterspec.Compile(assetlist.WithAssetDefaults(spec), assetlist.FieldsFor(x), actor) }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := surfaceDecls(t, path, readsAssetsSQL, assetFlagRE)
	want := map[string]bool{"hides": true, "counts": false, "compiles": false, "lists": true}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if g, ok := got[k]; !ok || g != v {
			t.Errorf("%s: got %v (%v), want %v", k, g, ok, v)
		}
	}
}
