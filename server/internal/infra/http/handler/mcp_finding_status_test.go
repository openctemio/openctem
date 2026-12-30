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
	h.SetWriteTools(&fakeConfirmer{approved: map[string]string{}}, &fakeCommenter{})
	h.SetFindingStatusTool(m, m)
	return h, m, f.ID().String()
}

func working(scope mcpoauth.Scope) *mcpoauthapp.Principal {
	return &mcpoauthapp.Principal{HeldAll: true, Scopes: []mcpoauth.Scope{scope}}
}

func statusArgs(id, status, reason string) json.RawMessage {
	b, _ := json.Marshal(updateFindingsArgs{FindingIDs: []string{id}, Status: status, Reason: reason})
	return b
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
	if _, err := h.toolFindingStatus(ctx, wtTenant, statusArgs(id, "confirmed", "why")); err != nil {
		t.Fatal(err)
	}
	if in := m.in; m.calls != 1 || in.Status != "confirmed" || in.Resolution != "why" || in.ActorID != wtUser || in.OnlyFrom != vulnerability.FindingStatusNew ||
		in.WithoutStatusPermission || in.HasFixApplyPermission || in.HasApprovePermission || in.HasVerifyPermission {
		t.Errorf("%+v", in)
	}
	fixer := connectionWith(t, working(mcpoauth.ScopeWrite), nil, "findings:fix_apply")
	if _, err := h.toolFindingStatus(fixer, wtTenant, statusArgs(id, "confirmed", "")); err != nil || !m.in.WithoutStatusPermission || !m.in.HasFixApplyPermission {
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
		if _, err := h.toolFindingStatus(ctx, wtTenant, statusArgs(id, c.status, "short")); err == nil || m.calls != 0 {
			t.Errorf("%s, run: %v, %d moves", name, err, m.calls)
		}
	}
	h, _, id := statusTool(t, ok...)
	ctx := connectionWith(t, working(mcpoauth.ScopeWrite), nil, "findings:status")
	for name, raw := range map[string]string{
		"none": `{"status":"confirmed"}`, "two": `{"status":"confirmed","finding_ids":["` + id + `","` + wtFinding + `"]}`, "no id": `{"status":"confirmed","finding_ids":["x"]}`,
		"hidden text": `{"status":"confirmed","finding_ids":["` + id + `"],"reason":"a\u202eb"}`,
	} {
		if _, err := h.planFindingStatus(ctx, wtTenant, json.RawMessage(raw), nil); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
}

// A confirmed change that is no longer what the page showed does not run.
func TestUpdateFindings_OnlyAsShown(t *testing.T) {
	h, m, id := statusTool(t, moveTo(vulnerability.FindingStatusConfirmed))
	ctx := connectionWith(t, working(mcpoauth.ScopeWrite), nil, "findings:status")
	c, err := h.planFindingStatus(ctx, wtTenant, statusArgs(id, "confirmed", ""), nil)
	if err != nil {
		t.Fatal(err)
	}
	shown := func(edit func(*ChangeView)) map[string]any {
		v := c.View
		v.Fields = []ChangeField{{Name: "status", Type: "status", Old: []ChangeValue{{Value: "new"}}, New: ChangeValue{Value: "confirmed"}}}
		v.Examples = []ChangeRecord{v.Examples[0]}
		edit(&v)
		_, msg, err := v.message()
		if err != nil {
			t.Fatal(err)
		}
		return msg.Params
	}
	same := func(*ChangeView) {}
	if got, err := h.findingStatusChanged(ctx, wtTenant, shown(same)); err != nil || got != nil {
		t.Fatalf("nothing changed: %+v %v", got, err)
	}
	if got, err := h.findingStatusChanged(ctx, wtTenant, shown(func(v *ChangeView) { v.Fields[0].Old[0].Value = "in_progress" })); err != nil || got == nil ||
		got.Findings[0].Reason != changeStatus || got.Findings[0].Now != "new" {
		t.Errorf("another status: %+v %v", got, err)
	}
	m.tickets = true
	if got, err := h.findingStatusChanged(ctx, wtTenant, shown(same)); err != nil || got == nil || len(got.Follows) != 1 || got.Follows[0] != "tickets" {
		t.Errorf("a ticket follows now: %+v %v", got, err)
	}
	h.findings = &fakeFindingReader{scopeErr: shared.ErrNotFound}
	if got, err := h.findingStatusChanged(ctx, wtTenant, shown(same)); err != nil || got == nil || got.Findings[0].Reason != changeGone {
		t.Errorf("out of sight: %+v %v", got, err)
	}
	if _, err := h.findingStatusChanged(ctx, wtTenant, map[string]any{}); err == nil {
		t.Error("a change that names no finding is as shown")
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
// connection that asked for the narrower one changes a status, and only after
// its person has confirmed it.
func TestUpdateFindings_UnderAListWithTheWiderScope(t *testing.T) {
	h, m, id := statusTool(t, moveTo(vulnerability.FindingStatusConfirmed))
	ctx := connectionWith(t, working(mcpoauth.ScopeFindingsWork), []string{"mcp:read", "mcp:write"}, "findings:status")
	tool, args := h.toolNamed("update_findings"), statusArgs(id, "confirmed", "why")
	if e := h.toolGate(ctx, wtTenant, tool); e != nil || !h.offered(ctx, wtTenant, tool) {
		t.Fatalf("the tool is not there: %+v", e)
	}
	res, _, answered := h.beforeAct(httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/mcp", nil), tool, wtTenant, args)
	if !answered || res == nil || m.calls != 0 {
		t.Errorf("it did not ask first: answered %v, %d moves, %v", answered, m.calls, res)
	}
	if _, err := h.toolFindingStatus(ctx, wtTenant, args); err != nil || m.calls != 1 || m.in.Status != "confirmed" {
		t.Errorf("once confirmed: %v, %d moves, %+v", err, m.calls, m.in)
	}
}

// SECURITY: a status can move tickets and start automations, so it waits for
// one press also on a connection whose comments run at once, and whatever the
// organization chose for this kind of work.
func TestUpdateFindings_WaitsWhereCommentsRunAtOnce(t *testing.T) {
	scopes := []mcpoauth.Scope{mcpoauth.ScopeWork, mcpoauth.ScopeFindingsWork}
	never := false
	for name, g := range map[string]mcpoauth.Grant{"nothing chosen": {}, "the person chose no questions": {AskFirst: &never}} {
		if g.AsksFirst(scopes) {
			t.Fatalf("%s: comments ask first, so this test shows nothing", name)
		}
		for setting, pol := range map[string]tenant.MCPSettings{
			"the default": {}, "a run stored for status": {Acts: map[string]string{string(aiact.GroupStatus): string(aiact.WayRun)}},
		} {
			h, m, id := statusTool(t, moveTo(vulnerability.FindingStatusConfirmed))
			p := &mcpoauthapp.Principal{HeldAll: true, Scopes: scopes, RunsAtOnce: !g.AsksFirst(scopes)}
			ctx := connectionWith(t, p, nil, "findings:status", "findings:comment")
			ctx = context.WithValue(ctx, mcpPolicyKey{}, pol)
			tool := h.toolNamed("update_findings")
			if way, err := h.actWay(ctx, wtTenant, tool, statusArgs(id, "confirmed", "why")); err != nil || way != aiact.WayAsk {
				t.Errorf("%s, %s: %v %v", name, setting, way, err)
			}
			if way, err := h.actWay(ctx, wtTenant, h.toolNamed("add_finding_comment"), json.RawMessage(`{"finding_id":"`+id+`","content":"x"}`)); err != nil || way != aiact.WayRun {
				t.Errorf("%s, %s: a comment: %v %v", name, setting, way, err)
			}
			res, _, answered := h.beforeAct(httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/mcp", nil), tool, wtTenant, statusArgs(id, "confirmed", "why"))
			if !answered || res == nil || m.calls != 0 {
				t.Errorf("%s, %s: answered %v, %d moves, %v", name, setting, answered, m.calls, res)
			}
		}
	}
}
