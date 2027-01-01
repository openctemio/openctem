package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/finding"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	"github.com/openctemio/openctem/server/pkg/domain/findinglifecycle"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// moveReader is a finding with the moves of the test.
type moveReader struct {
	*fakeFindingReader
	moves []findinglifecycle.Decision
}

func (m moveReader) ListFindingTransitions(context.Context, string, string, string, finding.TransitionPermissions) ([]findinglifecycle.Decision, vulnerability.FindingStatus, error) {
	return m.moves, m.finding.Status(), nil
}

type fakeMover struct {
	fakeActs
	in                   finding.UpdateFindingStatusInput
	calls                int
	tickets, automations bool
	moved                *vulnerability.Finding
}

func (m *fakeMover) UpdateFindingStatus(_ context.Context, _, _ string, in finding.UpdateFindingStatusInput) (*vulnerability.Finding, error) {
	m.in = in
	m.calls++
	return m.moved, nil
}

func (m *fakeMover) TicketsFollow(context.Context, shared.ID, []*vulnerability.Finding, []*vulnerability.Finding) (bool, error) {
	return m.tickets, nil
}

func (m *fakeMover) AutomationsFollow(context.Context, shared.ID, []*vulnerability.Finding) (bool, error) {
	return m.automations, nil
}

func moveTo(to vulnerability.FindingStatus, edit ...func(*findinglifecycle.Decision)) findinglifecycle.Decision {
	d := findinglifecycle.Decision{TransitionDecision: vulnerability.TransitionDecision{To: to, Allowed: true, Mode: vulnerability.TransitionDirect}}
	for _, e := range edit {
		e(&d)
	}
	return d
}

func statusTool(t *testing.T, moves ...findinglifecycle.Decision) (*MCPHandler, *fakeMover, string) {
	t.Helper()
	f := makeScannerFinding(t)
	m := &fakeMover{moved: f}
	h := newTestMCP(&fakeFindingReader{finding: f})
	h.findings = moveReader{&fakeFindingReader{finding: f}, moves}
	h.SetWriteTools(&fakeConfirmer{}, &fakeCommenter{})
	h.SetFindingStatusTool(m, m)
	return h, m, f.ID().String()
}

func working(scope mcpoauth.Scope) *mcpoauthapp.Principal {
	return &mcpoauthapp.Principal{HeldAll: true, Scopes: []mcpoauth.Scope{scope}}
}

func statusArgs(id, status, reason string) json.RawMessage {
	b, _ := json.Marshal(updateFindingsArgs{Changes: []findingChange{{FindingID: id, Status: status, Reason: reason}}})
	return b
}

// runStatus plans and carries out, as a change nobody has to confirm does.
func runStatus(ctx context.Context, h *MCPHandler, raw json.RawMessage) ([]ChangeResult, error) {
	c, err := h.planFindingStatus(ctx, wtTenant, raw, nil)
	if err != nil {
		return nil, err
	}
	return h.carryFindingStatus(ctx, wtTenant, raw, c.Items)
}

// The page shows the finding, its status before and after, what follows and
// what the AI wrote, and nothing has moved yet.
func TestUpdateFindings_ShowsTheChange(t *testing.T) {
	h, m, id := statusTool(t, moveTo(vulnerability.FindingStatusConfirmed))
	m.tickets, m.automations = true, true
	ctx := connectionWith(t, working(mcpoauth.ScopeWrite), nil, "findings:status")
	c, err := h.planFindingStatus(ctx, wtTenant, statusArgs(id, "confirmed", "reproduced it"), nil)
	if err != nil {
		t.Fatal(err)
	}
	v := c.View
	if _, _, err := v.message(); err != nil {
		t.Fatalf("the card cannot be shown: %v", err)
	}
	if v.Act != "finding.status" || v.Count != 1 || v.IDs[0] != id || v.Text != "reproduced it" || v.Undo != undoNo ||
		v.Fields[0].Old[0].Value != "new" || v.Fields[0].New.Value != "confirmed" || strings.Join(v.Follows, " ") != "tickets automations" {
		t.Errorf("%+v", v)
	}
	if m.calls != 0 {
		t.Error("the finding moved before the person confirmed")
	}
}

// What runs is the console's own function, with the rights of the connection
// and only from the status that was checked.
func TestUpdateFindings_RunsTheConsolesFunction(t *testing.T) {
	h, m, id := statusTool(t, moveTo(vulnerability.FindingStatusConfirmed))
	ctx := connectionWith(t, working(mcpoauth.ScopeWrite), nil, "findings:status")
	if _, err := runStatus(ctx, h, statusArgs(id, "confirmed", "why")); err != nil {
		t.Fatal(err)
	}
	if in := m.in; m.calls != 1 || in.Status != "confirmed" || in.Resolution != "why" || in.ActorID != wtUser || in.OnlyFrom != vulnerability.FindingStatusNew ||
		in.WithoutStatusPermission || in.HasFixApplyPermission || in.HasApprovePermission || in.HasVerifyPermission {
		t.Errorf("%+v", in)
	}
	fixer := connectionWith(t, working(mcpoauth.ScopeWrite), nil, "findings:fix_apply")
	if _, err := runStatus(fixer, h, statusArgs(id, "confirmed", "")); err != nil || !m.in.WithoutStatusPermission || !m.in.HasFixApplyPermission {
		t.Errorf("somebody who only fixes: %+v %v", m.in, err)
	}
}

func TestUpdateFindings_Refuses(t *testing.T) {
	ok := []findinglifecycle.Decision{moveTo(vulnerability.FindingStatusConfirmed), moveTo(vulnerability.FindingStatusInProgress)}
	one := func(e func(*findinglifecycle.Decision)) []findinglifecycle.Decision {
		return []findinglifecycle.Decision{moveTo(vulnerability.FindingStatusConfirmed, e)}
	}
	for name, c := range map[string]struct {
		moves        []findinglifecycle.Decision
		status, says string
	}{
		"closing":         {ok, "resolved", "status must be confirmed or in_progress"},
		"dismissing":      {ok, "false_positive", "propose_finding_status"},
		"no change":       {ok, "new", "status must be"},
		"no such move":    {nil, "confirmed", "cannot become confirmed"},
		"a second person": {one(func(d *findinglifecycle.Decision) { d.Mode = vulnerability.TransitionRequest }), "confirmed", "asks for more"},
		"more to fill in": {one(func(d *findinglifecycle.Decision) {
			d.Fields = []findinglifecycle.RequiredField{findinglifecycle.RequiredFields()[0]}
		}), "confirmed", "asks for more"},
		"a reason": {one(func(d *findinglifecycle.Decision) {
			d.Requires, d.NoteMinLen = []vulnerability.TransitionRequirement{vulnerability.RequireNote}, 20
		}), "confirmed", "at least 20 characters"},
		"not their fix": {one(func(d *findinglifecycle.Decision) {
			d.Allowed, d.Blocked = false, []vulnerability.TransitionBlock{{Code: vulnerability.BlockNotFixOwner}}
		}), "confirmed", "not assigned to the user"},
	} {
		h, m, id := statusTool(t, c.moves...)
		ctx := connectionWith(t, working(mcpoauth.ScopeWrite), nil, "findings:status")
		if _, err := h.planFindingStatus(ctx, wtTenant, statusArgs(id, c.status, "short"), nil); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s, asked: %v", name, err)
		}
		if _, err := runStatus(ctx, h, statusArgs(id, c.status, "short")); err == nil || m.calls != 0 {
			t.Errorf("%s, run: %v, %d moves", name, err, m.calls)
		}
	}
	h, _, id := statusTool(t, ok...)
	ctx := connectionWith(t, working(mcpoauth.ScopeWrite), nil, "findings:status")
	for name, raw := range map[string]string{
		"none": `{"changes":[]}`, "no id": `{"changes":[{"finding_id":"x","status":"confirmed"}]}`,
		"unknown field": `{"changes":[{"finding_id":"` + id + `","status":"confirmed","severity":"low"}]}`,
		"long reason":   `{"changes":[{"finding_id":"` + id + `","status":"confirmed","reason":"` + strings.Repeat("a", maxStatusReason+1) + `"}]}`,
		"hidden text":   `{"changes":[{"finding_id":"` + id + `","status":"confirmed","reason":"a\u202eb"}]}`,
		"twice":         `{"changes":[{"finding_id":"` + id + `","status":"confirmed"},{"finding_id":"` + id + `","status":"in_progress"}]}`,
	} {
		if _, err := h.planFindingStatus(ctx, wtTenant, json.RawMessage(raw), nil); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
	tool := h.toolNamed("update_findings")
	for name, raw := range map[string]string{
		"two in the earlier shape": `{"status":"confirmed","finding_ids":["` + id + `","` + wtFinding + `"]}`,
		"both shapes":              `{"status":"confirmed","finding_ids":["` + id + `"],"changes":[]}`,
	} {
		if _, _, err := strictArgs(tool, json.RawMessage(raw)); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
}

// A connection made for everyday work holds findings:fix_apply for report_fix.
// It does not get this tool through it, and is told what would.
func TestUpdateFindings_NeedsAConnectionThatWasAllowedIt(t *testing.T) {
	h, _, _ := statusTool(t)
	tool := h.toolNamed("update_findings")
	for _, c := range []struct {
		scope   mcpoauth.Scope
		offered []string
		ok      bool
		says    string
	}{
		{mcpoauth.ScopeWrite, nil, true, ""},
		{mcpoauth.ScopeFindingsWork, nil, true, ""},
		{mcpoauth.ScopeWork, nil, false, "allows mcp:findings.work"},
		{mcpoauth.ScopeWork, []string{"mcp:work", "mcp:findings.work"}, false, "allows mcp:findings.work"},
		{mcpoauth.ScopeWork, []string{"mcp:work"}, false, "their organization does not let"},
		// The wider scope on the list allows it too.
		{mcpoauth.ScopeFindingsWork, []string{"mcp:write"}, true, ""},
		{mcpoauth.ScopeWork, []string{"mcp:write"}, false, "allows mcp:findings.work"},
		// Allowed once, and taken off the organization's list since.
		{mcpoauth.ScopeFindingsWork, []string{"mcp:work"}, false, "their organization does not let"},
	} {
		ctx := connectionWith(t, working(c.scope), c.offered, "findings:fix_apply")
		e := h.toolGate(ctx, wtTenant, tool)
		if (e == nil) != c.ok || h.offered(ctx, wtTenant, tool) != c.ok || (e != nil && !strings.Contains(e.Message, c.says)) {
			t.Errorf("%s, offered %v: %+v", c.scope, c.offered, e)
		}
	}
}

// The organization's list names "mcp:write" and not "mcp:findings.work": a
// connection that asked for the narrower one changes a status, and asks first
// when its person switched that on.
func TestUpdateFindings_UnderAListWithTheWiderScope(t *testing.T) {
	for _, atOnce := range []bool{true, false} {
		h, m, id := statusTool(t, moveTo(vulnerability.FindingStatusConfirmed))
		p := working(mcpoauth.ScopeFindingsWork)
		p.GrantID, p.TenantID, p.UserID, p.RunsAtOnce = wtGrant, wtTenant, wtUser, atOnce
		ctx := connectionWith(t, p, []string{"mcp:read", "mcp:write"}, "findings:status")
		tool, args := h.toolNamed("update_findings"), statusArgs(id, "confirmed", "why")
		if e := h.toolGate(ctx, wtTenant, tool); e != nil || !h.offered(ctx, wtTenant, tool) {
			t.Fatalf("the tool is not there: %+v", e)
		}
		if _, run := h.beforeAct(httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/mcp", nil), tool, wtTenant, args); (run != nil) != atOnce || m.calls != 0 {
			t.Errorf("at once %v: runs %v, %d moves", atOnce, run != nil, m.calls)
		}
		if _, err := h.toolFindingStatus(ctx, wtTenant, args); err != nil || m.calls != 1 || m.in.Status != "confirmed" {
			t.Errorf("carried out: %v, %d moves, %+v", err, m.calls, m.in)
		}
	}
}

// A status, which can move tickets and start automations, is changed at once
// by default, as a comment is. The person for one application, or the
// organization, switches asking on; then nothing moves before the press.
func TestUpdateFindings_AsksOnlyWhereSwitchedOn(t *testing.T) {
	scopes := []mcpoauth.Scope{mcpoauth.ScopeWork, mcpoauth.ScopeFindingsWork}
	yes, never := true, false
	for _, c := range []struct {
		name string
		g    mcpoauth.Grant
		pol  tenant.MCPSettings
		want aiact.Way
	}{
		{"nothing chosen", mcpoauth.Grant{}, tenant.MCPSettings{}, aiact.WayRun},
		{"the person chose no questions", mcpoauth.Grant{AskFirst: &never}, tenant.MCPSettings{}, aiact.WayRun},
		{"the person asks", mcpoauth.Grant{AskFirst: &yes}, tenant.MCPSettings{}, aiact.WayAsk},
		{"the organization asks for all", mcpoauth.Grant{}, tenant.MCPSettings{ActsMode: string(aiact.ModeAskAll)}, aiact.WayAsk},
		{"the organization asks for status", mcpoauth.Grant{}, tenant.MCPSettings{Acts: map[string]string{string(aiact.GroupStatus): string(aiact.WayAsk)}}, aiact.WayAsk},
	} {
		h, m, id := statusTool(t, moveTo(vulnerability.FindingStatusConfirmed))
		p := &mcpoauthapp.Principal{GrantID: wtGrant, TenantID: wtTenant, UserID: wtUser, HeldAll: true, Scopes: scopes, RunsAtOnce: !c.g.AsksFirst()}
		ctx := connectionWith(t, p, nil, "findings:status", "findings:comment")
		ctx = context.WithValue(ctx, mcpPolicyKey{}, c.pol)
		tool := h.toolNamed("update_findings")
		args := statusArgs(id, "confirmed", "why")
		way := actWay(ctx, tool, args)
		res, run := h.beforeAct(httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/mcp", nil), tool, wtTenant, args)
		if asks := c.want == aiact.WayAsk; way != c.want || (run == nil) != asks || (asks && res == nil) || m.calls != 0 {
			t.Errorf("%s: way %v, runs %t, %d moves, %v", c.name, way, run != nil, m.calls, res)
		}
	}
}
