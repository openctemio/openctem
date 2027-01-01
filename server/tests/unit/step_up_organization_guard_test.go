package unit

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A step-up stands where it was made, so every caller that reads, spends or
// writes one says which organization it acts on. A new caller, or a changed
// one, has to be declared here with that argument.
func TestStepUpCallersNameTheOrganization(t *testing.T) {
	// position of the organization argument in each call
	argument := map[string]map[int]int{
		// method: argument count -> index of the organization
		"RecentAuthAt":    {4: 3},
		"SpendRecentAuth": {5: 3, 4: 2},
		"MarkStepUp":      {5: 3},
		// a fresh provider sign-in, the only kind that may count elsewhere
		"MarkProviderStepUp": {5: 3},
	}
	declared := []string{
		"app/auth/company_factor.go signedInRecently RecentAuthAt c.tenant.String()",
		"app/auth/entry_requirements.go CheckEntryToStopDeletion RecentAuthAt tenantID",
		"app/auth/link_proof.go VerifyLinkProof RecentAuthAt shared.ID{}",
		"app/auth/pending_link.go authenticatedSince RecentAuthAt sess.IDPTenantID()",
		"app/auth/stepup.go VerifyStepUp RecentAuthAt tenantID",
		"app/auth/stepup_session.go RecentAuthAt RecentAuthAt org",
		"app/auth/stepup_session.go SpendRecentAuth SpendRecentAuth org",
		"app/auth/stepup_session.go GetStepUpState RecentAuthAt tenantID",
		"app/auth/stepup_session.go StepUp RecentAuthAt org",
		"app/auth/stepup_session.go StepUp MarkStepUp org",
		"app/auth/stepup_session.go VerifySessionStepUp MarkStepUp org",
		"app/auth/stepup_session.go stampProviderAuthentication MarkProviderStepUp sess.IDPTenantID()",
		"app/auth/stepup_session.go stampProviderAuthentication MarkStepUp sess.IDPTenantID()",
		"infra/http/handler/local_auth_stepup_handler.go RecentAuthAt RecentAuthAt tenantID",
		"infra/http/handler/local_auth_stepup_handler.go SpendRecentAuth SpendRecentAuth tenantID",
		"infra/http/middleware/step_up.go evaluateRule SpendRecentAuth actedOnTenant(ctx)",
		"infra/http/middleware/step_up.go evaluateRule RecentAuthAt actedOnTenant(ctx)",
	}

	var found []string
	fset := token.NewFileSet()
	root := filepath.Join("..", "..", "internal")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(strings.TrimPrefix(path, root+string(filepath.Separator)))
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				positions, ok := argument[sel.Sel.Name]
				if !ok {
					return true
				}
				at, ok := positions[len(call.Args)]
				if !ok {
					found = append(found, name+" "+fn.Name.Name+" "+sel.Sel.Name+" (no organization)")
					return true
				}
				var expr bytes.Buffer
				if err := printer.Fprint(&expr, fset, call.Args[at]); err != nil {
					t.Fatal(err)
				}
				found = append(found, name+" "+fn.Name.Name+" "+sel.Sel.Name+" "+expr.String())
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(found)
	slices.Sort(declared)
	if !slices.Equal(found, declared) {
		t.Fatalf("callers of the step-up session functions changed; name the organization acted on and declare it here\nfound:\n%s\ndeclared:\n%s",
			strings.Join(found, "\n"), strings.Join(declared, "\n"))
	}
}
