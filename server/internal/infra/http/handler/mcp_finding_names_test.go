package handler

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// namesAsStored are the places of the MCP files that send a title as it is
// stored, each with the reason. Everything else goes through findingdetails:
// the title of a leaked secret can hold its value.
var namesAsStored = map[string]string{
	"mcp_pentest_tools.go: f.Title()":         "a pentest finding: a person wrote the title, and the tools have the rules of the campaign",
	"mcp_propose_tools.go: a.Title":           "the draft of a pentest finding, in the words of the application itself",
	"mcp_knowledge_tools.go: x.ChunkTitle":    "the heading of a document of the organization",
	"mcp_vulnerability_tools.go: r.Title":     "the title of a CVE, from the catalog",
	"mcp_save_tasks.go: t.Title":              "the title the application sent, before it is checked",
	"mcp_settings_handler.go: mcpoauth.Title": "the name of a permission",
	"mcp_oauth.go: s.Title":                   "the name of a permission",
}

// cleansNames are the functions a title may go through.
var cleansNames = []string{"findingdetails.Title", "findingdetails.SecretTitle", "shownTitle", "shownDisplayTitle", "taskTitle"}

func code(t *testing.T, fset *token.FileSet, n ast.Node) string {
	t.Helper()
	var b bytes.Buffer
	if err := printer.Fprint(&b, fset, n); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// titlesIn are the fields named Title in n that go through none of cleansNames.
func titlesIn(t *testing.T, fset *token.FileSet, n ast.Expr) (out []ast.Expr) {
	t.Helper()
	ast.Inspect(n, func(m ast.Node) bool {
		switch x := m.(type) {
		case *ast.CallExpr:
			fn := code(t, fset, x.Fun)
			// Without arguments it is a method, which the walk reports itself.
			return !slices.Contains(cleansNames, fn) && (len(x.Args) > 0 || !strings.HasSuffix(fn, ".Title"))
		case *ast.SelectorExpr:
			if strings.HasSuffix(x.Sel.Name, "Title") {
				out = append(out, x)
				return false
			}
		}
		return true
	})
	return out
}

// A title of a finding leaves an MCP tool or prompt only through findingdetails.
func TestMCP_NoFindingNameAsStored(t *testing.T) {
	files, err := filepath.Glob("mcp*.go")
	if err != nil {
		t.Fatal(err)
	}
	used, reads := map[string]bool{}, 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		report := func(n ast.Expr) {
			key := name + ": " + code(t, fset, n)
			if namesAsStored[key] == "" {
				t.Errorf("%s: %s goes out as it is stored; use findingdetails.Title", fset.Position(n.Pos()), code(t, fset, n))
			}
			used[key] = true
		}
		var walk func(n ast.Node, clean bool)
		walk = func(n ast.Node, clean bool) {
			ast.Inspect(n, func(m ast.Node) bool {
				if m == n {
					return true
				}
				switch x := m.(type) {
				case *ast.CallExpr:
					fn := code(t, fset, x.Fun)
					if slices.Contains(cleansNames, fn) {
						walk(x, true)
						return false
					}
					named := strings.HasSuffix(fn, ".Title") && len(x.Args) == 0 || strings.HasPrefix(fn, "vulnerability.FindingTitle") || strings.HasPrefix(fn, "vulnerability.FindingDisplayTitle")
					if named {
						reads++
						if !clean {
							report(x)
						}
						return false
					}
				case *ast.KeyValueExpr: // a field or a key that is a title, filled from one
					key := code(t, fset, x.Key)
					if u, err := strconv.Unquote(key); err == nil {
						key = u
					}
					if clean || !strings.Contains(strings.ToLower(key), "title") {
						return true
					}
					for _, sel := range titlesIn(t, fset, x.Value) {
						reads++
						report(sel)
					}
				}
				return true
			})
		}
		walk(file, false)
	}
	if reads < 8 {
		t.Errorf("only %d titles found: the guard does not see them any more", reads)
	}
	for key := range namesAsStored {
		if !used[key] {
			t.Errorf("%s is not there any more: take it off the list", key)
		}
	}
}

func TestMCP_NamesOfTasksAndGroupsWithoutASecret(t *testing.T) {
	const value, hash = "Zq7xK2mP9wLt4vNb8R", "5f3c9a7e"
	for _, tc := range []struct{ kind, title, want string }{
		{remediation.ActionKindManual, "Remove " + value + " from the shop", "Remove [hidden] from the shop"},
		{remediation.KindRotate, "Rotate the leaked stripe-access-token secret " + hash, "Rotate the leaked stripe-access-token secret"},
		{remediation.KindRotate, "Rotate the leaked secret " + hash, "Rotate the leaked secret"},
		{remediation.KindUpgrade, "Upgrade client-go to 0.0.0-20240101123456-abcdef123456", "Upgrade client-go to 0.0.0-20240101123456-abcdef123456"},
		{"", "Remove " + value, "Remove [hidden]"},
	} {
		if got := taskTitle(&remediation.Task{ActionKind: tc.kind, Title: tc.title}); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.kind, got, tc.want)
		}
	}
	stored := []remediation.Group{{Key: "rotate:secret:" + hash + "1b2d", Title: "Rotate the leaked secret " + hash}, {Key: "upgrade:npm:x", Title: "Upgrade x"}}
	shown := shownGroups(stored)
	if shown[0].Key != "rotate:secret" || strings.Contains(shown[0].Title, hash) || shown[1].Key != "upgrade:npm:x" || shown[1].Title != "Upgrade x" {
		t.Errorf("%+v", shown)
	}
	if !strings.Contains(stored[0].Key, hash) {
		t.Error("the groups of the service were changed")
	}
}

// The address of a leaked secret is never whole, whoever asks.
func TestMCP_AddressOfALeakedSecret(t *testing.T) {
	const value = "Zq7xK2mP9wLt4vNb8R"
	for source, whole := range map[vulnerability.FindingSource]bool{vulnerability.FindingSourceSecret: false, vulnerability.FindingSourceDAST: true} {
		f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), source, "tool", vulnerability.SeverityHigh, "m")
		if err != nil {
			t.Fatal(err)
		}
		f.SetLocation("https://shop.example.com/"+value+"/a?key=short7", 1, 1, 0, 0)
		target, incomplete := shownTarget(f, "shop", true)
		if has := strings.Contains(target, value) || strings.Contains(target, "short7"); has != whole || incomplete == whole {
			t.Errorf("%s: %q, incomplete %v", source, target, incomplete)
		}
	}
}
