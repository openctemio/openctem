package handler

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/authzdoc"
	"github.com/openctemio/openctem/server/pkg/domain/idempotency"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// mcpTwin names the REST routes that return (or change) the same data as an
// MCP tool or prompt. The routes' own gates are read from the source, so a
// permission or module added to a route is asked of the tool too.
type mcpTwin struct {
	routes []string
	// partial are permissions beyond RequiredPerm that the executor checks for
	// a part of the answer. TestMCP_*Need* (internal/server) prove each one.
	partial []string
	// notRequired are permissions of a route that the tool leaves out on
	// purpose, each with the decision.
	notRequired map[string]string
	// byPart marks a tool that answers part by part: each part checks the
	// permission and module of its own route and is refused alone. partial
	// lists the permissions its parts check, beside the ones that open it.
	byPart bool
	// onePage is for a route that serves many pages and takes the permission of
	// any of them: the tool serves one and asks for that page's.
	onePage onePage
	// everyone says why a tool or prompt asks for no permission: it returns
	// nothing of the organization that its own connection does not know.
	everyone string
	// application says why a tool has no REST route: only a connected
	// application does this. It still belongs to a module.
	application string
}

// onePage lets a tool ask for more than its route, never for less: permission
// is one the route accepts and the one that opens the tool, and why says which
// page it is (TestOnePageNeverAsksForLess).
type onePage struct{ permission, why string }

// twinReporter is the part of *testing.T that checkTwin needs.
type twinReporter interface {
	Helper()
	Errorf(format string, args ...any)
}

const (
	rFindings   = "GET /api/v1/findings"
	rFinding    = "GET /api/v1/findings/{id}"
	rAsset      = "GET /api/v1/assets/{id}"
	rCampaign   = "GET /api/v1/pentest/campaigns/{id}"
	rCampFinds  = "GET /api/v1/pentest/campaigns/{id}/findings"
	rPentestOne = "GET /api/v1/pentest/findings/{findingId}"
	rTemplates  = "GET /api/v1/pentest/templates"

	pFindings  = "findings:read"
	pTemplates = "pentest:templates:read"
)

// mcpAssetSectionTwins is the route of each get_asset section.
var mcpAssetSectionTwins = map[string]string{
	assetSecOwners: "GET /api/v1/assets/{id}/owners", assetSecTechnologies: "GET /api/v1/assets/{id}/technologies",
	assetSecOverview: rAsset,
	assetSecFindings: rFindings,
	assetSecCoverage: rAsset + "/coverage",
	assetSecPorts:    rAsset + "/resolved-ports",
	assetSecLineage:  rAsset + "/lineage",
	assetSecChanges:  rAsset + "/changes",
}

var mcpToolTwins = map[string]mcpTwin{
	"list_findings": {routes: []string{rFindings}},
	"get_finding": {routes: []string{rFinding, rFinding + "/priority-explanation", rFinding + "/transitions", rFinding + "/approvals",
		rFinding + "/retests", rFinding + "/ticket-links", "GET /api/v1/remediation/tasks"},
		partial: []string{"findings:remediation:read"}, byPart: true},
	"finding_stats":            {routes: []string{"GET /api/v1/findings/stats"}},
	"explain_finding_priority": {routes: []string{"GET /api/v1/findings/{id}/priority-explanation"}},
	"list_finding_transitions": {routes: []string{"GET /api/v1/findings/{id}/transitions"}},
	"list_remediation_groups":  {routes: []string{"GET /api/v1/findings/remediation-groups"}},
	"list_active_cves": {routes: []string{"GET /api/v1/vulnerability-exposures"}, notRequired: map[string]string{
		"findings:vulnerabilities:read": "Decided, do not add it: no OAuth scope carries this permission, so asking for it " +
			"would refuse every connected AI application. The tool returns only the caller's own findings, grouped by CVE, " +
			"with public catalog facts.",
	}},
	"get_exposure_chains": {routes: []string{"GET /api/v1/attack-surface/exposure-chains"}},
	"compliance_posture":  {routes: []string{"GET /api/v1/compliance/stats", "GET /api/v1/compliance/frameworks"}},
	"list_assets":         {routes: []string{"GET /api/v1/assets"}},
	"search_assets":       {routes: []string{"GET /api/v1/assets", rFindings}, partial: []string{pFindings}},
	"get_asset":           {routes: assetSectionRoutes(), partial: []string{pFindings}},
	"check_scope":         {routes: []string{"POST /api/v1/scope/check"}},
	"list_campaigns":      {routes: []string{"GET /api/v1/pentest/campaigns", rCampaign + "/stats"}},
	"my_work": {routes: []string{"GET /api/v1/pentest/campaigns", rCampaign + "/stats", rFindings, "GET /api/v1/approvals", "GET /api/v1/remediation/tasks"},
		partial: []string{"findings:remediation:read"}, byPart: true},
	"list_tasks": {routes: []string{"GET /api/v1/remediation/tasks"}},
	"get_task": {routes: []string{"GET /api/v1/remediation/tasks/{task_id}", "GET /api/v1/remediation/tasks/{task_id}/members",
		"GET /api/v1/remediation/tasks/{task_id}/ticket-links"}, partial: []string{pFindings}},
	"get_status":             {routes: []string{rFinding + "/approvals", rFinding + "/retests"}},
	"get_campaign":           {routes: []string{rCampaign, rCampaign + "/members"}},
	"campaign_report_stats":  {routes: []string{rCampaign + "/stats"}},
	"list_campaign_findings": {routes: []string{rCampFinds}},
	"get_pentest_finding":    {routes: []string{rPentestOne}},
	"list_retests":           {routes: []string{"GET /api/v1/pentest/findings/{findingId}/retests"}},
	"list_finding_templates": {routes: []string{rTemplates}},
	"add_finding_comment":    {routes: []string{"POST /api/v1/findings/{id}/comments"}},
	"propose_finding_status": {routes: []string{"POST /api/v1/findings/{id}/approvals"}},
	"report_fix":             {routes: []string{"POST /api/v1/findings/actions/fix-applied"}},
	"update_findings": {routes: []string{"PATCH /api/v1/findings/{id}/status", "POST /api/v1/findings/{id}/assign", "POST /api/v1/findings/{id}/unassign",
		"POST /api/v1/findings/actions/assign-to-owners"}, byPart: true},
	"save_tasks": {routes: []string{"POST /api/v1/remediation/tasks", "PATCH /api/v1/remediation/tasks/{task_id}",
		"POST /api/v1/remediation/tasks/{task_id}/members", "POST /api/v1/remediation/moves",
		"GET /api/v1/remediation/tasks/owner-candidates"}, partial: []string{"findings:read"}}, // asked through Also
	"undo_change":           {routes: []string{"POST /api/v1/ai-work/runs/{id}/undo"}},
	"withdraw_request":      {routes: []string{"POST /api/v1/approvals/{id}/cancel"}},
	"draft_pentest_finding": {routes: []string{"POST /api/v1/pentest/campaigns/{id}/findings"}},
	"get_guide":             {everyone: "text compiled into the server, the same for every organization"},
	"about_connection": {everyone: "the names of the connection's own organization and person, which every member sees, " +
		"and the version, which every signed-in person sees (GET /api/v1/version)"},
	"describe_agent": {application: "what the application says about itself, stored for its own connection; the person sees it, it gives nothing"},
}

var mcpPromptTwins = map[string]mcpTwin{
	"exec_summary":         {routes: []string{rCampFinds, rCampaign, rCampaign + "/members", rCampaign + "/stats"}},
	"attack_narrative":     {routes: []string{rCampFinds, rCampaign}},
	"finding_writeup":      {routes: []string{rPentestOne, rTemplates}, partial: []string{pTemplates}},
	"remediation_guidance": {routes: []string{rPentestOne}},

	"openctem-check-assets":    {everyone: "a guide, as get_guide returns it"},
	"openctem-check-cve":       {everyone: "a guide, as get_guide returns it"},
	"openctem-fix-findings":    {everyone: "a guide, as get_guide returns it"},
	"openctem-my-work-today":   {everyone: "a guide, as get_guide returns it"},
	"openctem-setup":           {everyone: "a guide, as get_guide returns it"},
	"openctem-verify-findings": {everyone: "a guide, as get_guide returns it"},
	"openctem-weekly-report":   {everyone: "a guide, as get_guide returns it"},
	"openctem-write-findings":  {everyone: "a guide, as get_guide returns it"},
}

func assetSectionRoutes() []string {
	out := make([]string, 0, len(mcpAssetSectionTwins))
	for _, r := range mcpAssetSectionTwins {
		out = append(out, r)
	}
	return out
}

// newFullMCP has every optional tool on.
func newFullMCP() *MCPHandler {
	h := newTestMCPWithPentest(&fakeFindingReader{}, &fakePentestReader{})
	h.SetAssetContext(&fakeAssetCtx{}, "https://openctem.example")
	h.SetScopeCheck(&scopeFake{}, &scopeFake{}, &scopeFake{}, &scopeFake{})
	h.SetWriteTools(&fakeConfirmer{}, &fakeCommenter{})
	h.SetProposalTools(&fakeApprovalRequester{}, "https://openctem.example")
	h.SetPentestDraftTool(&fakeDrafter{}, "https://openctem.example")
	h.SetAIAgentWork(nil)
	h.SetFindingStatusTool(fakeActs{}, fakeActs{})
	h.SetTaskWriter(MCPTaskServices{Tasks: fakeTaskWriter{}, Groups: fakeTaskGroups{}, Keys: fakeKeys{}})
	h.SetUndoTool(fakeActs{})
	h.SetFindingAssigners(fakeActs{}, fakeActs{})
	h.SetActTools(MCPActServices{Fixes: fakeActs{}, Requests: fakeActs{}, Notifier: fakeActs{}})
	for _, setup := range mcpAreaSetups {
		setup(h)
	}
	return h
}

// The services of save_tasks, which nobody calls here: they only switch it on.
type (
	fakeTaskWriter struct{ MCPTaskWriter }
	fakeTaskGroups struct{ MCPTaskGroups }
	fakeKeys       struct{ idempotency.Store }
)

// fakeActs are services nobody calls: they only switch the tools on.
type fakeActs struct{}

func (fakeActs) PlanFix(context.Context, string, string, string, []string) (*finding.FixPlan, error) {
	return &finding.FixPlan{}, nil
}

func (fakeActs) BulkFixApplied(context.Context, string, string, finding.BulkFixAppliedInput) (*finding.BulkFixAppliedResult, error) {
	return &finding.BulkFixAppliedResult{}, nil
}

func (fakeActs) UpdateFindingStatus(context.Context, string, string, finding.UpdateFindingStatusInput) (*vulnerability.Finding, error) {
	return nil, shared.ErrNotFound
}

func (fakeActs) AssignFinding(context.Context, string, string, string, string) (*vulnerability.Finding, error) {
	return nil, shared.ErrNotFound
}

func (fakeActs) UnassignFinding(context.Context, string, string, string) (*vulnerability.Finding, error) {
	return nil, shared.ErrNotFound
}

func (fakeActs) AssigneeVisible(context.Context, string, string) bool { return false }

func (fakeActs) PlanOwnerAssignment(context.Context, string, string, string, vulnerability.FindingStatus) (*finding.OwnerAssignment, error) {
	return nil, shared.ErrNotFound
}

func (fakeActs) AssignToAssetOwner(context.Context, string, string, string) (*finding.OwnerAssignment, error) {
	return nil, shared.ErrNotFound
}

func (fakeActs) TicketsFollow(context.Context, shared.ID, []*vulnerability.Finding, []*vulnerability.Finding) (bool, error) {
	return false, nil
}

func (fakeActs) AutomationsFollow(context.Context, shared.ID, []*vulnerability.Finding) (bool, error) {
	return false, nil
}

func (fakeActs) CancelApproval(context.Context, finding.CancelApprovalInput) (*vulnerability.Approval, error) {
	return nil, shared.ErrNotFound
}
func (fakeActs) Notify(context.Context, notificationdom.NotificationParams) error { return nil }

func (fakeActs) UndoKinds(context.Context, finding.UndoInput) (status, assign bool, err error) {
	return true, false, nil
}

func (fakeActs) UndoAIChanges(context.Context, finding.UndoInput) ([]finding.UndoResult, error) {
	return nil, shared.ErrNotFound
}

func (fakeActs) PlanUndo(context.Context, finding.UndoInput) (finding.UndoPlan, finding.UndoResult, error) {
	return finding.UndoPlan{}, finding.UndoResult{}, shared.ErrNotFound
}

// TestMCPToolsAndPromptsMatchTheirRESTRoutes: every tool and prompt names its
// REST routes and asks for what they ask for. A new one without an entry
// fails here, and so does a route whose gate changes without its tool.
func TestMCPToolsAndPromptsMatchTheirRESTRoutes(t *testing.T) {
	parsed, err := authzdoc.ParseRoutes("../../../..")
	if err != nil {
		t.Fatal(err)
	}
	gates := map[string]authzdoc.Gate{}
	for _, r := range parsed {
		gates[r.Key()] = r.Gate
	}
	h := newFullMCP()
	tools, prompts := map[string]bool{}, map[string]bool{}
	for _, tool := range h.tools {
		tools[tool.Name] = true
		twin := mcpToolTwins[tool.Name]
		if len(tool.OrPerms) > 0 {
			twin.partial = append(slices.Clone(twin.partial), tool.OrPerms...)
			// Either opens the tool, so a route that needs one of them always
			// would be stricter than its tool.
			for _, key := range twin.routes {
				if twin.byPart {
					break
				}
				if need := gates[key].Permissions; slices.ContainsFunc(need, func(p string) bool { return slices.Contains(tool.perms(), p) }) {
					t.Errorf("tool %s takes any of %v, its route %s needs %v", tool.Name, tool.perms(), key, need)
				}
			}
		}
		checkTwin(t, "tool "+tool.Name, tool.RequiredPerm, tool.Module, twin, gates)
	}
	for _, p := range h.prompts {
		prompts[p.Name] = true
		twin := mcpPromptTwins[p.Name]
		if p.AlsoPerm != "" {
			twin.partial = append(slices.Clone(twin.partial), p.AlsoPerm)
		}
		checkTwin(t, "prompt "+p.Name, p.RequiredPerm, p.Module, twin, gates)
	}
	for name := range mcpToolTwins {
		if !tools[name] {
			t.Errorf("mcpToolTwins has %q, which is not a tool", name)
		}
	}
	for name := range mcpPromptTwins {
		if !prompts[name] {
			t.Errorf("mcpPromptTwins has %q, which is not a prompt", name)
		}
	}
	for _, s := range assetSections {
		if mcpAssetSectionTwins[s] == "" {
			t.Errorf("get_asset section %q has no REST route in mcpAssetSectionTwins", s)
		}
	}
	// A tool behind a setter newFullMCP does not call would escape the above.
	for _, name := range mcpNamesInSource(t) {
		if !tools[name] && !prompts[name] {
			t.Errorf("%q is defined in the source but not switched on in newFullMCP", name)
		}
	}
}

func checkTwin(t twinReporter, what, perm, module string, twin mcpTwin, gates map[string]authzdoc.Gate) {
	t.Helper()
	if twin.everyone != "" {
		if perm != "" || module != "" || len(twin.routes) > 0 || len(twin.partial) > 0 {
			t.Errorf("%s is recorded as open to every connection, but asks for %q or %v in module %q", what, perm, twin.partial, module)
		}
		return
	}
	if twin.application != "" {
		if module == "" || len(twin.routes) > 0 {
			t.Errorf("%s is recorded as only for applications: it needs a module (%q) and no route (%v)", what, module, twin.routes)
		}
		return
	}
	if len(twin.routes) == 0 {
		t.Errorf("%s names no REST route: add it to the twins table with the routes that return the same data", what)
		return
	}
	need, modules := map[string]bool{}, map[string]bool{}
	var anyOf [][]string
	for _, key := range twin.routes {
		g, ok := gates[key]
		if !ok || len(g.Permissions)+len(g.AnyOf) == 0 {
			t.Errorf("%s: %q is not a route with a permission", what, key)
			continue
		}
		if g.MinRole != "" || g.StepUp {
			t.Errorf("%s: %q has a gate this test does not compare; extend it", what, key)
		}
		for _, p := range g.Permissions {
			need[p] = true
		}
		anyOf = append(anyOf, g.AnyOf...)
		for _, m := range g.Modules {
			modules[m] = true
		}
	}
	has := map[string]bool{perm: true}
	for _, p := range twin.partial {
		has[p] = true
	}
	for p := range need {
		if !has[p] && twin.notRequired[p] == "" {
			t.Errorf("%s does not ask for %s, which its REST routes %v need", what, p, twin.routes)
		}
	}
	// A route that takes any permission of a group: the tool must ask for one
	// of them, so whoever may use the tool may use the route.
	inGroup := map[string]bool{}
	one := twin.onePage
	if one != (onePage{}) && (one.permission == "" || one.why == "" || one.permission != perm) {
		t.Errorf("%s asks for %q, onePage names %q (%q): it needs the permission that opens the tool, and why", what, perm, one.permission, one.why)
		one = onePage{}
	}
	used := false
	for _, group := range anyOf {
		if !slices.ContainsFunc(group, func(p string) bool { return has[p] }) {
			t.Errorf("%s asks for none of %v, one of which its REST routes %v need", what, group, twin.routes)
		}
		onlyOne := one.permission != "" && len(group) > 1 && slices.Contains(group, one.permission)
		used = used || onlyOne
		for _, p := range group {
			// Whoever the route lets in, the tool lets in.
			if !has[p] && twin.notRequired[p] == "" && !onlyOne {
				t.Errorf("%s refuses %s, which its REST routes %v accept", what, p, twin.routes)
			}
			inGroup[p] = true
		}
	}
	if one != (onePage{}) && !used {
		t.Errorf("%s: onePage names %q, which no route of %v takes as one of several", what, one.permission, twin.routes)
	}
	for p := range has {
		if !need[p] && !inGroup[p] {
			t.Errorf("%s asks for %q, which its REST routes %v do not", what, p, twin.routes)
		}
	}
	for p, why := range twin.notRequired {
		if has[p] || !need[p] {
			t.Errorf("%s: %s is recorded as left out on purpose, which no longer matches: %s", what, p, why)
		}
	}
	if !twin.byPart && (module != "" && !modules[module] || module == "" && len(modules) > 0) {
		t.Errorf("%s is in module %q, its REST routes in %v", what, module, modules)
	}
}

type twinProblems []string

func (*twinProblems) Helper() {}
func (p *twinProblems) Errorf(format string, args ...any) {
	*p = append(*p, fmt.Sprintf(format, args...))
}

func TestOnePageNeverAsksForLess(t *testing.T) {
	const route = "GET /api/v1/views"
	many := map[string]authzdoc.Gate{route: {AnyOf: [][]string{{"findings:read", "assets:read", "scans:read"}}}}
	strict := map[string]authzdoc.Gate{route: {AnyOf: many[route].AnyOf, Permissions: []string{"team:update"}}}
	page := onePage{permission: "findings:read", why: "the Findings page"}
	for name, tc := range map[string]struct {
		perm  string
		page  onePage
		gates map[string]authzdoc.Gate
		want  string // "" when the guard has nothing to say
	}{
		"the page's permission":                    {"findings:read", page, many, ""},
		"without onePage":                          {"findings:read", onePage{}, many, "refuses assets:read"},
		"no permission":                            {"", page, many, "asks for none of"},
		"no permission, named so":                  {"", onePage{why: "the Findings page"}, many, "asks for none of"},
		"one the route does not accept":            {"audit:read", page, many, "asks for none of"},
		"one the route does not accept, named so":  {"audit:read", onePage{"audit:read", "a page"}, many, `asks for "audit:read", which its REST routes`},
		"another one than the tool's":              {"scans:read", page, many, "onePage names"},
		"without the reason":                       {"findings:read", onePage{permission: "findings:read"}, many, "and why"},
		"what the route always needs is still due": {"findings:read", page, strict, "does not ask for team:update"},
		"a route without a choice":                 {"findings:read", page, map[string]authzdoc.Gate{route: {Permissions: []string{"findings:read"}}}, "takes as one of several"},
	} {
		var got twinProblems
		checkTwin(&got, "tool x", tc.perm, "", mcpTwin{routes: []string{route}, onePage: tc.page}, tc.gates)
		if all := strings.Join(got, "\n"); (tc.want == "") != (len(got) == 0) || !strings.Contains(all, tc.want) {
			t.Errorf("%s: want %q, the guard says %q", name, tc.want, all)
		}
	}
}

// mcpNamesInSource is the Name of every mcpTool and mcpPrompt literal in the
// MCP files of this package.
func mcpNamesInSource(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		n := e.Name()
		if !strings.HasPrefix(n, "mcp_") || !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), n, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(node ast.Node) bool {
			lit, ok := node.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if isMCPDef(lit.Type) && !isUnknownNameEntry(lit) {
				names = append(names, literalName(t, n, lit))
			}
			if arr, ok := lit.Type.(*ast.ArrayType); ok && isMCPDef(arr.Elt) {
				for _, el := range lit.Elts {
					if c, ok := el.(*ast.CompositeLit); ok && c.Type == nil {
						names = append(names, literalName(t, n, c))
					}
				}
			}
			return true
		})
	}
	if len(names) < len(mcpToolTwins) {
		t.Fatalf("found only %d definitions in the source: %v", len(names), names)
	}
	slices.Sort(names)
	return names
}

// isUnknownNameEntry reports the stand-in the audit log gets for a call of a
// name that does not exist; it defines no tool.
func isUnknownNameEntry(lit *ast.CompositeLit) bool {
	if len(lit.Elts) != 1 {
		return false
	}
	kv, ok := lit.Elts[0].(*ast.KeyValueExpr)
	if !ok {
		return false
	}
	v, ok := kv.Value.(*ast.Ident)
	return ok && v.Name == "mcpUnknownName"
}

func isMCPDef(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && (id.Name == "mcpTool" || id.Name == "mcpPrompt")
}

func literalName(t *testing.T, file string, lit *ast.CompositeLit) string {
	t.Helper()
	for _, el := range lit.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if k, ok := kv.Key.(*ast.Ident); !ok || k.Name != "Name" {
			continue
		}
		if v, ok := kv.Value.(*ast.BasicLit); ok {
			if s, err := strconv.Unquote(v.Value); err == nil {
				return s
			}
		}
		t.Errorf("%s: a tool or prompt name must be a plain string", file)
	}
	return ""
}
