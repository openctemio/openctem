package unit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// SECURITY (secret-finding-lines R15): the match and the lines of a secret
// finding leave the platform by no way: no model, ticket, export, notification
// or log. These are the only places that read a finding's code; a new reader
// fails here and is added only after a check that it leaves a secret
// finding's code out.
var findingCodeReaders = map[string]string{
	"internal/infra/http/handler/vulnerability_handler.go": "the finding itself, to a person who may read it",
	"internal/app/finding/vulnerability_service.go":        "steps of a data flow, which a secret finding has not",
	"internal/infra/postgres/finding_repository.go":        "storage",
	"internal/app/ingest/processor_findings.go":            "storage, hidden before",
	"pkg/domain/vulnerability/finding_source_record.go":    "storage, hidden before",
	"internal/app/aibundle/bundle.go":                      "TestBuild_SecretFindingNeverSendsSnippet",
	"internal/app/aitriage/service.go":                     "TestTriagePrompt_NoSnippetForASecretFinding",
	"internal/app/aisecond/second.go":                      "second_test.go",
}

func TestSecretFinding_CodeNeverLeaves(t *testing.T) {
	root := filepath.Join("..", "..")
	seen := map[string]bool{}
	for _, dir := range []string{"cmd", "internal", "pkg"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) != 0 {
					return true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Snippet" || sel.Sel.Name == "ContextSnippet") {
					seen[rel] = true
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for file := range seen {
		if findingCodeReaders[file] == "" {
			t.Errorf("%s reads the code of a finding: check that a secret finding's code stays inside, then list it", file)
		}
	}
	for file := range findingCodeReaders {
		if !seen[file] {
			t.Errorf("%s no longer reads the code of a finding: remove it from the list", file)
		}
	}
}
