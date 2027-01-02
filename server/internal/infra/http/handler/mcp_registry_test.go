package handler

import (
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
)

// mcpWriteToolAllowlist is the complete set of tools that change data. Adding
// a tool with Write: true fails TestMCPWriteToolAllowlist until it is listed
// here WITH the security review that approved it. Rules a new tool must meet:
//   - runs only through the web confirmation (the person approves the exact
//     arguments, in the web console, never in the assistant);
//   - uses the scoped service path (tenant from context, acting user, data
//     scope), never an admin path;
//   - returns tenant text only through untrustedResult;
//   - any fetch goes through pkg/httpsec;
//   - deleting, scanning, sending data out and changing many always wait for
//     the person, whatever anybody set (aiact, the floor of a kind);
//   - it must NEVER approve, accept a risk, approve a false positive or change
//     integration configuration. MCP may create an approval request through
//     the transition engine; it never decides one.
var mcpWriteToolAllowlist = map[string]string{
	"add_finding_comment": "findings:comment; OAuth person only; exact text confirmed in the web page; " +
		"hidden characters rejected; client visibility needs lead or reviewer; runs at once with mcp:work, except for the client; " +
		"up to 50 in one call, each checked and answered as a single one, never to the client and never where the person is asked",
	"report_fix": "findings:fix_apply; OAuth person only; 1 to 200 findings, in progress and the person's own (BulkFixApplied checks assignee, group, owner), " +
		"or confirmed or in progress in an open remediation task of theirs; a new finding is never reported or confirmed; " +
		"always confirmed in the web page, and only while it is as shown; " +
		"never closes: fix_applied stays open until verified; the person is told; hidden characters rejected",
	"save_tasks": "findings:remediation:write and findings:read, through the task service of the task routes (data scope, owner rule, history); " +
		"OAuth person only; runs at once unless the person or organization asks to be asked; at most 20 tasks and 500 findings a call; " +
		"findings out of sight answer not found; gives nobody more reach (an owner who cannot open the findings is refused); " +
		"sends nothing to a tracker; hidden characters rejected",
	"update_findings": "findings:status, or findings:fix_apply for starting one's own fix, as the REST route; findings:assign for who works on it (the caller, nobody, or the owner of the asset: never a person the application names); a connection with mcp:write or mcp:findings.work only; " +
		"OAuth person only; one finding, to confirmed or in_progress (UpdateFindingStatus decides); always confirmed in the web page, and only while it is as shown; " +
		"never closes, dismisses or reopens; hidden characters rejected",
	"undo_change": "findings:status, or findings:fix_apply, as the REST route, and per change the right that change needs, read again for each; " +
		"a connection with mcp:write or mcp:findings.work only; OAuth person only; only changes this connection made for this person in the last 30 days " +
		"(UndoAIChanges decides); puts recorded values back only where the finding still holds what the change left",
	"withdraw_request": "findings:write or findings:request, as the REST route; OAuth person only; the requester's own request (CancelApproval); " +
		"at once only when this application filed it, else confirmed; the finding does not change; the person is told",
}

// mcpProposalToolAllowlist is the complete set of proposal tools: they file
// a request in the person's name that ANOTHER person decides, and run without
// a per-call confirmation. A new one needs the same review: the request must
// go through a flow whose four-eyes rule refuses the requester.
var mcpProposalToolAllowlist = map[string]string{
	"propose_finding_status": "findings:write or findings:request, as the REST request route; OAuth person only; files RequestApproval with RequestedVia " +
		"(ByAutomation, never decided alone); Approval.Approve and SelfApproveSolo refuse the requester; " +
		"data scope and AI egress checked first; hidden characters rejected",
	"draft_pentest_finding": "pentest:findings:write; OAuth person only; campaign membership, TLP and AI switch first; " +
		"CreateUnifiedFinding as the person (never admin), always a draft, drafted_via kept on edits; " +
		"ApplyPentestTransition refuses the creator confirming it; hidden characters rejected",
}

func TestMCPProposalToolAllowlist(t *testing.T) {
	h := newFullMCP()
	n := 0
	for _, tool := range h.tools {
		if tool.Propose {
			n++
			if strings.TrimSpace(mcpProposalToolAllowlist[tool.Name]) == "" {
				t.Errorf("proposal tool %q is not in mcpProposalToolAllowlist", tool.Name)
			}
			if tool.Write {
				t.Errorf("tool %q is both a proposal and a confirmed write", tool.Name)
			}
		}
		// findings:write reaches an MCP token only through the scopes for
		// requests: a tool needing it files one, or withdraws one.
		if slices.ContainsFunc(tool.perms(), func(p string) bool {
			return p == "findings:write" || p == "findings:request" || p == "pentest:findings:write"
		}) && !tool.Propose && tool.Name != "withdraw_request" && aiact.DecideAct(aiact.Settings{}, tool.actPerm(), aiact.Facts{}, tool.Acts...) == aiact.WayRun {
			t.Errorf("tool %q needs a wide write permission, files no request and never asks: name its kind of work (Acts)", tool.Name)
		}
	}
	if n != len(mcpProposalToolAllowlist) {
		t.Errorf("%d proposal tools, allowlist has %d", n, len(mcpProposalToolAllowlist))
	}
}

func TestMCPWriteToolAllowlist(t *testing.T) {
	h := newFullMCP()
	var got []string
	for _, tool := range h.tools {
		if tool.Write {
			got = append(got, tool.Name)
			if note := mcpWriteToolAllowlist[tool.Name]; strings.TrimSpace(note) == "" {
				t.Errorf("write tool %q is not in mcpWriteToolAllowlist: add it with its security review note (see the rules above it)", tool.Name)
			}
			if tool.prepare == nil && tool.plan == nil {
				t.Errorf("write tool %q has no confirmation step (prepare)", tool.Name)
			}
		}
	}
	sort.Strings(got)
	if len(got) != len(mcpWriteToolAllowlist) {
		t.Errorf("write tools %v differ from the allowlist", got)
	}
}

// TestMCPCanRequestButNeverApprove: no tool, listed or not, can decide an
// approval, accept a risk or perform another privileged decision. Approving
// stays in the web console.
func TestMCPCanRequestButNeverApprove(t *testing.T) {
	h := newFullMCP()
	banned := []string{"approve", "reject", "decide", "accept", "false_positive", "fp_", "integration", "confirm", "grant", "revoke", "role"}
	// What these words say always waits for the person on a page.
	asks := map[string]aiact.Group{"delete": aiact.GroupDelete, "remove": aiact.GroupDelete, "launch": aiact.GroupScans,
		"scan_start": aiact.GroupScans, "run_scan": aiact.GroupScans, "retest": aiact.GroupScans, "export": aiact.GroupExport}
	everything := aiact.Settings{Groups: map[aiact.Group]aiact.Way{}}
	for _, c := range aiact.Choices(h.ActGroups()) {
		everything.Groups[c.Group] = aiact.WayRun
	}
	for _, tool := range h.tools {
		name := strings.ToLower(tool.Name)
		for _, b := range banned {
			if strings.Contains(name, b) {
				t.Errorf("tool %q looks like a privileged decision (%q); MCP never decides approvals", tool.Name, b)
			}
		}
		if !tool.changes() {
			continue
		}
		for word, kind := range asks {
			if strings.Contains(name, word) && !slices.Contains(aiact.KindsOf(tool.actPerm(), tool.Acts...), kind) {
				t.Errorf("tool %q must have the kind of work %s", tool.Name, kind)
			}
		}
		for _, p := range slices.Concat(tool.perms(), tool.Also) {
			if mcpoauth.NeverOverMCP(p) {
				t.Errorf("tool %q uses %s, which no connection carries", tool.Name, p)
			}
		}
		// Changes run at once; what cannot be undone, or is never an AI's,
		// does not, whatever an organization set.
		kept := slices.ContainsFunc(aiact.KindsOf(tool.actPerm(), tool.Acts...), func(g aiact.Group) bool {
			return g == aiact.GroupDelete || g == aiact.GroupDecide || g == aiact.GroupSecrets || g == aiact.GroupAdmin
		})
		if kept && aiact.DecideAct(everything, tool.actPerm(), aiact.Facts{}, tool.Acts...) == aiact.WayRun {
			t.Errorf("tool %q can run without its person", tool.Name)
		}
	}
	for _, p := range h.prompts {
		if strings.Contains(strings.ToLower(p.Name), "approve") {
			t.Errorf("prompt %q must not approve anything", p.Name)
		}
	}
}

// TestMCPToolsListStatic: tools/list never carries tenant data. Two tenants
// whose stores differ get byte-identical definitions, so tool-description
// poisoning from tenant data is impossible.
func TestMCPToolsListStatic(t *testing.T) {
	list := func(tenant string, fr *fakeFindingReader) string {
		h := newTestMCPWithPentest(fr, &fakePentestReader{})
		h.ListEveryTool()
		h.SetWriteTools(&fakeConfirmer{}, &fakeCommenter{})
		out := wtRequest(t, h, true, allToolPerms(h), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		b, _ := json.Marshal(out["result"])
		_ = tenant
		return string(b)
	}
	f1 := makePentestFinding(t)
	a := list("tenant-a", &fakeFindingReader{finding: f1})
	b := list("tenant-b", &fakeFindingReader{})
	if a != b {
		t.Fatal("tools/list differs between tenants")
	}
	if strings.Contains(a, f1.Title()) {
		t.Fatal("tenant data in a tool definition")
	}
	// prompts/list likewise
	p := func() string {
		h := newTestMCPWithPentest(&fakeFindingReader{finding: f1}, &fakePentestReader{})
		out := wtRequest(t, h, true, allToolPerms(h), `{"jsonrpc":"2.0","id":1,"method":"prompts/list"}`)
		bb, _ := json.Marshal(out["result"])
		return string(bb)
	}
	first, second := p(), p()
	if first != second || strings.Contains(first, f1.Title()) {
		t.Fatal("prompts/list carries tenant data")
	}
}

func allToolPerms(h *MCPHandler) []string {
	var perms []string
	for _, tool := range h.tools {
		perms = append(perms, tool.perms()...)
	}
	for _, p := range h.prompts {
		perms = append(perms, p.RequiredPerm)
	}
	return perms
}
