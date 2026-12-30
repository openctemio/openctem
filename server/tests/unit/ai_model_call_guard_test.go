package unit

// Every request to an AI model is written in one of the files below, each with the
// check of what the connection may get (docs/architecture/ai-use-cases.md). A new
// place is added here together with its own check and a test that reads the bytes
// the model gets.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"path/filepath"
	"strings"
	"testing"
)

var aiModelCalls = map[string]string{
	"internal/app/assistant/run.go":      "the assistant's class for the connection, read again before each call; earlier answers and results up to it",
	"internal/app/aitriage/service.go":   "the use case's class for the connection of the provider",
	"internal/app/aianalysis/builtin.go": "the use case's class for the connection of the provider, and the AI agent's own",
	"internal/app/aisecond/second.go":    "the class of the first question, on the connection of the first question",
	"internal/infra/llm/problem.go":      "fixed test texts, nothing of an organization",
	"cmd/ai-check-eval/ask.go":           "sample findings of the evaluation, nothing of an organization",
}

func TestEveryAIModelCallIsKnown(t *testing.T) {
	const root = "../.."
	found := map[string]bool{}
	for _, dir := range []string{"internal", "pkg", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(n ast.Node) bool {
				var typ ast.Expr
				switch x := n.(type) {
				case *ast.CompositeLit:
					typ = x.Type
				case *ast.ValueSpec: // var r llm.CompletionRequest, filled field by field
					typ = x.Type
				default:
					return true
				}
				name := ""
				switch x := typ.(type) {
				case *ast.SelectorExpr:
					name = x.Sel.Name
				case *ast.Ident:
					name = x.Name
				}
				if name == "CompletionRequest" {
					rel, _ := filepath.Rel(root, path)
					found[filepath.ToSlash(rel)] = true
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for f := range found {
		if aiModelCalls[f] == "" {
			t.Errorf("%s asks an AI model and is not known here: say which check decides what the connection may get", f)
		}
	}
	for f := range maps.Keys(aiModelCalls) {
		if !found[f] {
			t.Errorf("%s asks no AI model any more: remove it here", f)
		}
	}
}
