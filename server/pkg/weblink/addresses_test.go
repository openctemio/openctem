package weblink

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// dynamicPart stands for a part of an address the code fills in (an id).
const dynamicPart = "DYNAMIC"

// addressNameRe names the fields and variables that hold a console address.
var addressNameRe = regexp.MustCompile(`^(URL|Link|Href|ActionURL|url|link|href|.*(Notice|Notify|Alert|Settings|Inbox|Queue|Changes)(URL|Path|Link))$`)

// verbRe is a formatting verb inside an address made with fmt.Sprintf.
var verbRe = regexp.MustCompile(`%[+#]?[a-z]`)

// notConsole are the folders whose paths are addresses of an API, never of
// a console page.
var notConsole = []string{
	"cmd",
	"internal/extensionhost",
	"internal/infra/http/routes",
	"internal/infra/scm",
	"pkg/jobsign",
	"pkg/sensorproto",
	"tests",
}

// notPages are single addresses that begin like a console page and are none.
var notPages = map[string]string{
	"/oauth/authorize":                        "authorization server endpoint",
	"/oauth/device_authorization":             "authorization server endpoint",
	"/oauth/register":                         "authorization server endpoint",
	"/oauth/revoke":                           "authorization server endpoint",
	"/oauth/token":                            "authorization server endpoint",
	"/findings/" + dynamicPart + "/asset_ref": "place in a results file",
}

type consoleAddress struct {
	at, address string
	// params are the parameters the function around the address sets with
	// url.Values, when the address ends in an encoded query.
	params []string
}

// consolePages returns the console's pages as path patterns ("/findings/[id]").
func consolePages(t *testing.T) []string {
	t.Helper()
	root := filepath.Join("..", "..", "..", "web", "src", "app")
	var pages []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != "page.tsx" {
			return err
		}
		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		var segs []string
		for _, s := range strings.Split(filepath.ToSlash(rel), "/") {
			if s != "." && !strings.HasPrefix(s, "(") {
				segs = append(segs, s)
			}
		}
		pages = append(pages, "/"+strings.Join(segs, "/"))
		return nil
	})
	if err != nil {
		t.Fatalf("read the console's pages: %v", err)
	}
	if len(pages) < 50 {
		t.Fatalf("only %d console pages found: the folder moved", len(pages))
	}
	return pages
}

// pageOf returns the page an address path opens, "" when there is none. A
// page with a fixed name wins over one with a parameter.
func pageOf(path string, pages []string) string {
	want := strings.Split(strings.Trim(path, "/"), "/")
	found := ""
	for _, page := range pages {
		have := strings.Split(strings.Trim(page, "/"), "/")
		if len(have) != len(want) {
			continue
		}
		ok, exact := true, true
		for i := range have {
			switch {
			case have[i] == want[i]:
			case strings.HasPrefix(have[i], "["):
				exact = false
			default:
				ok = false
			}
		}
		if ok && exact {
			return page
		}
		if ok {
			found = page
		}
	}
	return found
}

// queryValues reads query_values.json: for each page, the query parameters
// the server may set and the values the page knows ("*": an id). The web's
// server-addresses.test.ts holds the same file against the pages.
func queryValues(t *testing.T) map[string]map[string][]string {
	t.Helper()
	raw, err := os.ReadFile("query_values.json")
	if err != nil {
		t.Fatalf("read the known query values: %v", err)
	}
	out := map[string]map[string][]string{}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("query_values.json: %v", err)
	}
	return out
}

// checkAddress says what is wrong with a console address, "" when it opens
// a page and every query value is one the page knows.
func checkAddress(address string, pages []string, known map[string]map[string][]string) string {
	u, err := url.Parse(address)
	if err != nil {
		return "does not parse"
	}
	path := u.Path
	if strings.HasSuffix(path, "/") {
		path += dynamicPart // "/findings/" is completed with an id later
	}
	page := pageOf(path, pages)
	if page == "" {
		return "no console page has this address"
	}
	for name, values := range u.Query() {
		if name == dynamicPart {
			continue // an encoded query: its names are in consoleAddress.params
		}
		allowed, ok := known[page][name]
		if !ok {
			return "the page " + page + " has no known parameter " + name + " (query_values.json)"
		}
		for _, v := range values {
			if !slices.Contains(allowed, v) && !slices.Contains(allowed, "*") {
				return "the page " + page + " knows no " + name + "=" + v + " (query_values.json)"
			}
		}
	}
	return ""
}

// addressesIn returns the console addresses written in one package.
func addressesIn(fset *token.FileSet, files []*ast.File, firstSegments map[string]bool) []consoleAddress {
	consts := map[string]string{}
	var text func(e ast.Expr) (string, bool)
	text = func(e ast.Expr) (string, bool) {
		switch v := e.(type) {
		case *ast.BasicLit:
			if v.Kind != token.STRING {
				return "", false
			}
			s, err := strconv.Unquote(v.Value)
			return s, err == nil
		case *ast.Ident:
			s, ok := consts[v.Name]
			return s, ok
		case *ast.ParenExpr:
			return text(v.X)
		case *ast.BinaryExpr:
			if v.Op != token.ADD {
				return "", false
			}
			left, ok := text(v.X)
			if !ok {
				return "", false // a base address decides: not a console path
			}
			right, ok := text(v.Y)
			if !ok {
				right = dynamicPart
			}
			return left + right, true
		}
		return "", false
	}
	for _, f := range files {
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, s := range g.Specs {
				vs := s.(*ast.ValueSpec)
				for i, name := range vs.Names {
					if i < len(vs.Values) {
						if val, ok := text(vs.Values[i]); ok {
							consts[name.Name] = val
						}
					}
				}
			}
		}
	}

	var out []consoleAddress
	var params []string // of the function being read
	add := func(e ast.Expr, named bool) bool {
		s, ok := text(e)
		if !ok || !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.ContainsAny(s, " {}*\n") {
			return false
		}
		s = verbRe.ReplaceAllString(s, dynamicPart)
		first, _, _ := strings.Cut(strings.TrimPrefix(s, "/"), "/")
		if i := strings.IndexAny(first, "?#"); i >= 0 {
			first = first[:i]
		}
		if first == "" || (!named && !firstSegments[first]) {
			return false
		}
		a := consoleAddress{at: fset.Position(e.Pos()).String(), address: s}
		if strings.HasSuffix(s, "?"+dynamicPart) {
			a.params = params
		}
		out = append(out, a)
		return true
	}
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.ImportSpec:
				return false
			case *ast.FuncDecl:
				params = queryNames(v, text)
			case *ast.KeyValueExpr:
				if k, ok := v.Key.(*ast.Ident); ok && addressNameRe.MatchString(k.Name) && add(v.Value, true) {
					return false
				}
			case *ast.AssignStmt:
				if len(v.Lhs) != 1 || len(v.Rhs) != 1 {
					return true
				}
				name := ""
				switch l := v.Lhs[0].(type) {
				case *ast.Ident:
					name = l.Name
				case *ast.SelectorExpr:
					name = l.Sel.Name
				}
				if addressNameRe.MatchString(name) && add(v.Rhs[0], true) {
					return false
				}
			case *ast.BinaryExpr:
				if add(v, false) {
					return false
				}
			case *ast.BasicLit:
				add(v, false)
			}
			return true
		})
	}
	return out
}

// queryNames returns the names a function sets in a url.Values.
func queryNames(fn *ast.FuncDecl, text func(ast.Expr) (string, bool)) []string {
	var names []string
	ast.Inspect(fn, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.CallExpr:
			if sel, ok := v.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Set" && len(v.Args) == 2 {
				if name, ok := text(v.Args[0]); ok {
					names = append(names, name)
				}
			}
		case *ast.CompositeLit:
			sel, ok := v.Type.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Values" {
				return true
			}
			for _, e := range v.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					if name, ok := text(kv.Key); ok {
						names = append(names, name)
					}
				}
			}
		}
		return true
	})
	return names
}

// Every address the server puts into a notice, an e-mail or a job log opens
// a page of the console, and a tab, view or filter it names is one the page
// knows. An address nobody opens before a person needs it is wrong for
// months without a sign.
func TestServerAddressesOpenAPage(t *testing.T) {
	pages, known := consolePages(t), queryValues(t)
	for address, want := range map[string]bool{
		"/settings/scanning/ci":            false,
		"/ci-cd?tab=setup":                 false,
		"/ci-cd?view=settings":             false,
		"/ci-cd?tab=gate":                  true,
		"/findings/" + dynamicPart:         true,
		"/findings/" + dynamicPart + "/no": false,
		"/findings?closure_reason=x":       false,
	} {
		if got := checkAddress(address, pages, known); (got == "") != want {
			t.Fatalf("self-check: %q gives %q", address, got)
		}
	}
	for page := range known {
		if !slices.Contains(pages, page) {
			t.Errorf("query_values.json names %s, which is no page", page)
		}
	}

	firstSegments := map[string]bool{}
	for _, p := range pages {
		first, _, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
		firstSegments[first] = true
	}
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	packages := map[string][]*ast.File{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			rel, _ := filepath.Rel(root, path)
			if d.Name() == "testdata" || slices.Contains(notConsole, filepath.ToSlash(rel)) {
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
		packages[filepath.Dir(path)] = append(packages[filepath.Dir(path)], f)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, files := range packages {
		for _, a := range addressesIn(fset, files, firstSegments) {
			if notPages[a.address] != "" {
				continue
			}
			checked++
			for _, name := range a.params {
				page := pageOf(strings.TrimSuffix(a.address, "?"+dynamicPart), pages)
				if _, ok := known[page][name]; !ok {
					t.Errorf("%s: %q sets %s, which the page is not known to read (query_values.json)", a.at, a.address, name)
				}
			}
			if wrong := checkAddress(a.address, pages, known); wrong != "" {
				t.Errorf("%s: %q: %s", a.at, a.address, wrong)
			}
		}
	}
	if checked < 50 {
		t.Fatalf("only %d addresses found: the reader no longer sees them", checked)
	}
	t.Logf("%d addresses checked", checked)
}
