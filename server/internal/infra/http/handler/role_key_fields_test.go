package handler

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/ssochange"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
)

// plainRoleFields are files whose "role" is not a role in the organization:
// team, pentest, platform administration, chat and file roles, and the owner's
// next role, which is never one of the two with two keys.
var plainRoleFields = []string{
	"admin_auth_handler.go", "admin_console_handler.go", "admin_platform_role_handler.go", "admin_promotion_handler.go",
	"admin_session_handler.go", "admin_user_handler.go", "ai_access_handler.go", "ai_analysis_handler.go",
	"assistant_chat_handler.go", "campaigns_handler.go", "ci_pipeline_handler.go", "exploration_story_handler.go",
	"finding_evidence_items_handler.go", "group_handler.go", "mcp_finding_parts.go", "mcp_pentest_discovery.go",
	"mcp_pentest_tools.go", "mcp_prompts.go", "org_trust_handler.go", "ownership_transfer_handler.go",
	"pentest_completion_handler.go", "pentest_handler.go", "pentest_team_groups_handler.go", "remediation_task_handler.go",
	"sensor_config_report_handler.go", "ticket_link_handler.go",
}

var roleField = regexp.MustCompile(`json:"(\w+_)?role(,omitempty)?"`)

// plainFields are the role fields of a source file typed as plain text.
func plainFields(t *testing.T, name string, src any) (found []string) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, name, src, 0)
	if err != nil {
		t.Fatal(err)
	}
	ast.Inspect(file, func(n ast.Node) bool {
		// JSON writes a map key of a string type untranslated.
		if m, ok := n.(*ast.MapType); ok {
			if sel, ok := m.Key.(*ast.SelectorExpr); ok && sel.Sel.Name == "Key" {
				if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "rolekey" {
					found = append(found, fset.Position(m.Pos()).String())
				}
			}
		}
		f, ok := n.(*ast.Field)
		if !ok || f.Tag == nil || !roleField.MatchString(f.Tag.Value) || strings.Contains(f.Tag.Value, "oneof=owner\"") {
			return true
		}
		typ := f.Type
		if p, ok := typ.(*ast.StarExpr); ok {
			typ = p.X
		}
		if id, ok := typ.(*ast.Ident); ok && id.Name == "string" {
			found = append(found, fset.Position(f.Pos()).String())
		}
		return true
	})
	return found
}

// A role in the organization is a rolekey.Key in every request and answer, so
// either key is read and the shown one is written.
func TestRoleFieldsAreRoleKeys(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) < 100 {
		t.Fatalf("handler sources: %d %v", len(files), err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") || slices.Contains(plainRoleFields, name) {
			continue
		}
		for _, at := range plainFields(t, name, nil) {
			t.Errorf("%s: a role as plain text; type it rolekey.Key", at)
		}
	}
	planted := "package x\ntype a struct {\n R string `json:\"default_role\"`\n S *string `json:\"role,omitempty\"`\n K rolekey.Key `json:\"role\"`\n M map[rolekey.Key]int\n}"
	if got := plainFields(t, "planted.go", planted); len(got) != 3 {
		t.Errorf("planted plain fields found: %v, want 3", got)
	}
}

// A sign-in change waiting for the owner shows the shown key and stays stored
// with the key the previous release reads.
func TestSSOChangePayload_ShowsTheShownRoleKey(t *testing.T) {
	for in, want := range map[string]string{
		`{"default_role":"fixer","enabled":true}`:    `"default_role":"remediator"`,
		`{"jit_role":"fixer"}`:                       `"jit_role":"remediator"`,
		`{"default_role":"member","idp_sso_url":""}`: `{"default_role":"member","idp_sso_url":""}`,
		`{"default_role":null}`:                      `{"default_role":null}`,
	} {
		c := &ssochange.Change{Payload: json.RawMessage(in)}
		if got := string(toSSOChangeResponse(c).Payload); !strings.Contains(got, want) || string(c.Payload) != in {
			t.Errorf("%s answers %s, stored %s", in, got, c.Payload)
		}
	}
}

// The owner's review of a prepared sign-in setup names every role by its shown key.
func TestOrganizationSSOReview_ShowsTheShownRoleKey(t *testing.T) {
	raw, err := json.Marshal(toOrganizationSSOReview(&ssodraft.Review{
		Replaces: "connection", PreparedByRole: "fix_lead", KeptRole: "fixer", NewPeopleRole: "fixer",
	}))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"role":"remediation_lead"`, `"kept":{"domains":[],"auto_provision":false,"role":"remediator"`, `"new_people":{"domains":[],"role":"remediator"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("no %s in %s", want, raw)
		}
	}
}

// Only a built-in role is renamed: an organization's own role may have the slug.
func TestAIAccessRole_ShowsTheShownRoleKey(t *testing.T) {
	if got := toAIAccessRole(aiaccess.Role{Slug: "fixer", System: true}).Slug; got != "remediator" {
		t.Errorf("built-in: %q", got)
	}
	if got := toAIAccessRole(aiaccess.Role{Slug: "fixer"}).Slug; got != "fixer" {
		t.Errorf("the organization's own: %q", got)
	}
}
