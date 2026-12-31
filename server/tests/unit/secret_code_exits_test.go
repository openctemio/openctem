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
// finding leave the platform by one way only, to an application that may read
// details of findings, and only when the value is seen to be hidden in them
// (mcp-finding-details R36 to R42). No model, ticket, export, notification or
// log gets them. These are the only places that read a finding's code; a new reader
// fails here and is added only after a check that it leaves a secret
// finding's code out.
var findingCodeReaders = map[string]string{
	"internal/infra/http/handler/vulnerability_handler.go": "the finding itself, to a person who may read it",
	"internal/infra/http/handler/finding_code_mask.go":     "its data flow, TestFindingAnswer_OtherCodeOfASecret",
	"internal/app/finding/vulnerability_service.go":        "gives the stored data flow to the handler",
	"internal/app/ticketing/data_flow.go":                  "TestDataFlowSection_NotForSecretsOrExposedData",
	"pkg/domain/vulnerability/data_flow.go":                "joins the stored steps of a data flow for the two above",
	"internal/infra/postgres/finding_repository.go":        "storage",
	"internal/app/ingest/processor_findings.go":            "storage, hidden before",
	"pkg/domain/vulnerability/finding_source_record.go":    "storage, hidden before",
	"internal/app/codeview/codeview.go":                    "the one way code goes out, internal/app/codeview tests",
	"internal/app/codeview/credential.go":                  "asks whether the value was taken out",
	"internal/app/aibundle/bundle.go":                      "TestBuild_SecretFindingNeverSendsSnippet",
	"internal/app/aitriage/service.go":                     "TestTriagePrompt_NoSnippetForASecretFinding",
	"internal/app/aisecond/second.go":                      "second_test.go",
	"internal/app/tenantai/masking.go":                     "TestBundleInput_NoNamesOfASecretFinding",
	"internal/app/aiquestion/question.go":                  "TestNew_NoLinesOfASecret",
	"internal/app/findingdetails/findingdetails.go":        "TestRead_NoCodeOfASecret",
	"internal/app/findingdetails/code_access.go":           "the stored lines around a finding, built only for one that is no secret, TestDetails_SecretHasNoCodeAccess",
	"internal/app/findingdetails/flow.go":                  "the data flow, built only for a finding that is no secret, TestDetails_SecretHasNoFlow",
	"internal/app/findingdetails/secret.go":                "the lines with the value hidden, to an application that may read details, TestSecret_NotLocatedStaysInside",
	"internal/app/aiquestion/flow.go":                      "TestFlow_LeakedSecretHasNone",
	"internal/app/aitriage/data_flow.go":                   "stores it on the finding for the question, TestDataFlow_ReadOnlyWhenThereIsOne",
	"internal/app/aitriage/check_question.go":              "asks only whether there is some",
	"internal/app/aieval/set.go":                           "made-up cases, asks only whether there is some",
	"cmd/ai-check-eval/ask.go":                             "made-up cases of the evaluation",
}

func TestSecretFinding_CodeNeverLeaves(t *testing.T) {
	checkReaders(t, findingCodeReaders, "reads the code of a finding: check that a secret finding's code stays inside", func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return false
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		switch sel.Sel.Name {
		case "Snippet", "ContextSnippet", "DataFlows", "RelatedLocations", "Stacks":
			return len(call.Args) == 0
		}
		return sel.Sel.Name == "AssembleDataFlows"
	})
}

// secretFactReaders: whoever writes the scanned file controls the facts of a
// secret, so no gate, severity, status, deadline or grouping may read them.
var secretFactReaders = map[string]string{
	"internal/app/ingest/secret_redact.go":                 "makes the state agree with the lines",
	"internal/app/ingest/processor_findings.go":            "storage",
	"internal/infra/postgres/finding_repository.go":        "storage: which picture is newer",
	"internal/infra/http/handler/vulnerability_handler.go": "shows them",
	"internal/app/findingdetails/secret.go":                "tells them, and by them whether a text leaves",
	"pkg/domain/vulnerability/secret_facts.go":             "holds them",
	"pkg/domain/vulnerability/finding.go":                  "merges them",
	"pkg/domain/vulnerability/finding_context_fits.go":     "shows the hidden lines beside their match",
}

// SECURITY (secret-finding-lines R10): facts never decide.
func TestSecretFacts_DecideNothing(t *testing.T) {
	checkReaders(t, secretFactReaders, "reads the facts of a secret: they must not decide anything", func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.Ident:
			return v.Name == "FindingMetaSecretFacts" || v.Name == "SecretFactsKey"
		case *ast.CallExpr:
			sel, ok := v.Fun.(*ast.SelectorExpr)
			return ok && len(v.Args) == 0 && sel.Sel.Name == "SecretFacts"
		case *ast.BasicLit:
			return strings.Contains(v.Value, "_secret_facts")
		}
		return false
	})
}

// checkReaders compares the files where match holds with the listed ones.
func checkReaders(t *testing.T, listed map[string]string, why string, match func(ast.Node) bool) {
	t.Helper()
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
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(n ast.Node) bool {
				if n != nil && match(n) {
					seen[filepath.ToSlash(rel)] = true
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
		if listed[file] == "" {
			t.Errorf("%s %s, then list it", file, why)
		}
	}
	for file := range listed {
		if !seen[file] {
			t.Errorf("%s no longer matches: remove it from the list", file)
		}
	}
}
