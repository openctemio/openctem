package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/internal/app/retest"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

var _ = registerMCPArea(mcpArea{
	twins: map[string]mcpTwin{"request_retest": {routes: []string{"POST /api/v1/findings/{id}/retests"}}},
	writes: map[string]string{"request_retest": "findings:verify, as the REST route; a connection with mcp:write or mcp:findings.work only; OAuth person only; " +
		"1 to 50 findings the person sees (data scope, campaign and AI limits checked here, because RequestMany trusts its caller); names neither a target nor a check nor a status; " +
		"cooldown, caps and the organization's scope decide in retest.Service; a clean check may close the finding, and the answer says so"},
	args: map[string]any{"request_retest": requestRetestArgs{}},
	questions: []findQuestion{
		{"check this finding again", "request_retest"},
		{"is the finding really fixed", "request_retest"},
		{"kiểm tra lại phát hiện này", "request_retest"},
		{"lỗi này đã sửa thật chưa", "request_retest"},
	},
	setup: func(h *MCPHandler) { h.SetRetestTool(&fakeRetester{}) },
})

// fakeRetester answers each finding with the outcome of the test, queued
// without one.
type fakeRetester struct {
	in  []retest.BulkInput
	out map[shared.ID]retest.BulkItem
}

func (f *fakeRetester) RequestMany(_ context.Context, in retest.BulkInput) retest.BulkResult {
	f.in = append(f.in, in)
	var res retest.BulkResult
	for _, id := range in.FindingIDs {
		it, ok := f.out[id]
		if !ok {
			rid := shared.NewID()
			it = retest.BulkItem{Outcome: retest.BulkQueued, RetestID: &rid}
		}
		it.FindingID = id
		res.Items = append(res.Items, it)
	}
	return res
}

func retestTool(t *testing.T, n int) (*MCPHandler, *fakeRetester, *fakeConfirmer, []string) {
	t.Helper()
	set, ids := map[shared.ID]*vulnerability.Finding{}, []string{}
	for range n {
		f := makeScannerFinding(t)
		set[f.ID()] = f
		ids = append(ids, f.ID().String())
	}
	h, r, conf := newTestMCP(&fakeFindingReader{set: set}), &fakeRetester{}, &fakeConfirmer{}
	h.SetWriteTools(conf, &fakeCommenter{})
	h.SetRetestTool(r)
	return h, r, conf, ids
}

func retestCall(t *testing.T, h *MCPHandler, asks bool, args any) (map[string]any, bool) {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	text, isErr := resultText(wtRequestAs(t, h, true, asks, []string{"findings:verify"},
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"request_retest","arguments":`+string(raw)+`}}`))
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	return out, isErr
}

// A started check may close the finding, and the answer says that first.
func TestRequestRetest_SaysThatACleanCheckCanClose(t *testing.T) {
	h, r, _, ids := retestTool(t, 2)
	out, isErr := retestCall(t, h, false, map[string]any{"finding_ids": []string{ids[0], ids[1], ids[0]}})
	say, _ := out[fieldSay].(string)
	if isErr || out[fieldState] != answerDone || !strings.HasPrefix(say, "Done. Checks started: 2. A clean check can close a finding as fixed") {
		t.Fatalf("%v", out)
	}
	started, _ := out["started"].([]any)
	if len(started) != 2 || started[0].(map[string]any)["retest_id"] == "" || out["created"] != nil || out["not_done"] != nil || out["not_started"] != nil ||
		!strings.Contains(fmt.Sprint(out[answerNext]), "get_finding") {
		t.Errorf("%v", out)
	}
	if len(r.in) != 1 || len(r.in[0].FindingIDs) != 2 {
		t.Fatalf("asked for %+v", r.in)
	}
	in := r.in[0]
	if in.TenantID.String() != wtTenant || in.RequestedBy == nil || in.RequestedBy.String() != wtUser || in.Audit.ActorID != wtUser || in.Audit.TenantID != wtTenant {
		t.Errorf("not in the person's name: %+v", in)
	}
}

// Each finding answers for itself: out of the scope, asked a moment ago, a
// check that runs already (the running one is named, no second is started).
func TestRequestRetestScopeRateRunning(t *testing.T) {
	running := shared.NewID()
	for _, c := range []struct {
		item    retest.BulkItem
		outcome string
		code    string
	}{
		{retest.BulkItem{Outcome: retest.BulkInFlight, RetestID: &running}, outcomeLeftOut, "running"},
		{retest.BulkItem{Outcome: retest.BulkRateLimited, Reason: retest.ReasonTooSoon}, outcomeLeftOut, "too_soon"},
		{retest.BulkItem{Outcome: retest.BulkRateLimited}, outcomeLeftOut, "busy"},
		{retest.BulkItem{Outcome: retest.BulkNotEligible, Reason: retest.ReasonTargetRefused}, outcomeLeftOut, "out_of_scope"},
		{retest.BulkItem{Outcome: retest.BulkNotEligible, Reason: retest.ReasonStatusNotEligible}, outcomeLeftOut, "not_in_this_status"},
		{retest.BulkItem{Outcome: retest.BulkNotEligible, Reason: retest.ReasonNoToolRule}, outcomeLeftOut, "no_check"},
		{retest.BulkItem{Outcome: retest.BulkNoSensor, Reason: retest.ReasonNoSensor}, outcomeLeftOut, "no_sensor"},
		{retest.BulkItem{Outcome: retest.BulkNotFound}, outcomeLeftOut, "not_found"},
		{retest.BulkItem{Outcome: retest.BulkFailed}, outcomeFailed, "not_started"},
	} {
		h, r, _, ids := retestTool(t, 2)
		r.out = map[shared.ID]retest.BulkItem{shared.MustIDFromString(ids[1]): c.item}
		out, isErr := retestCall(t, h, false, map[string]any{"finding_ids": ids})
		say, _ := out[fieldSay].(string)
		if isErr || out[fieldState] != answerPartlyDone || !strings.HasPrefix(say, "DONE ONLY IN PART. Checks started: 1 of 2.") || utf8.RuneCountInString(say) > 200 {
			t.Fatalf("%s: %v", c.code, out)
		}
		left := out["not_started"].([]any)
		why := out["why"].(map[string]any)
		one := left[0].(map[string]any)
		if len(left) != 1 || one["finding_id"] != ids[1] || one["code"] != c.code || len(why) != 1 || why[c.code] == "" || why[c.code] == nil {
			t.Errorf("%s: %v, %v", c.code, left, why)
		}
		if c.code == "running" && one["retest_id"] != running.String() {
			t.Errorf("the running check is not named: %v", one)
		}

		// Alone, it never sounds done and promises no closing.
		h, r, _, ids = retestTool(t, 1)
		r.out = map[shared.ID]retest.BulkItem{shared.MustIDFromString(ids[0]): c.item}
		out, isErr = retestCall(t, h, false, map[string]any{"finding_ids": ids})
		say, _ = out[fieldSay].(string)
		if (c.outcome == outcomeLeftOut && isErr) || out[fieldState] == answerDone || strings.HasPrefix(say, sayDone) || strings.Contains(say, "clean check") {
			t.Errorf("%s alone: %v", c.code, out)
		}
	}
}

// Where it asks, the card says what follows, nothing starts before the press,
// and only the findings shown are checked.
func TestRequestRetest_AsksWithWhatFollows(t *testing.T) {
	h, r, conf, ids := retestTool(t, 3)
	conf.perms = []string{"findings:verify"} // what the connection holds at the press
	h.moveFollows = &fakeMover{tickets: true}
	out, isErr := retestCall(t, h, true, map[string]any{"finding_ids": ids})
	if isErr || out["status"] != statusConfirmationRequired || len(r.in) != 0 {
		t.Fatalf("%v, started %d", out, len(r.in))
	}
	view, _ := json.Marshal(conf.rows[conf.last].SummaryParams[changeViewParam])
	var v ChangeView
	if err := json.Unmarshal(view, &v); err != nil {
		t.Fatal(err)
	}
	if v.Act != "finding.retest" || v.Count != 3 || v.BySeverity["medium"] != 3 || !slices.Equal(v.Follows, []string{"scan", "closes", "tickets"}) || v.Undo != undoNo {
		t.Errorf("%+v", v)
	}
	if _, err := conf.press(h); err != nil {
		t.Fatal(err)
	}
	if len(r.in) != 1 || len(r.in[0].FindingIDs) != 3 {
		t.Errorf("after the press: %+v", r.in)
	}
}

// The tool stands for asking only: a call that also names a status, a target
// or a check is refused before anything starts, and a finding out of sight
// answers like one that does not exist and takes the others with it.
func TestRequestRetest_HostileArguments(t *testing.T) {
	h, r, _, ids := retestTool(t, 2)
	for name, args := range map[string]map[string]any{
		"a status":          {"finding_ids": ids, "status": "resolved"},
		"an outcome":        {"finding_ids": ids, "outcome": "confirmed_fixed"},
		"a target":          {"finding_ids": ids, "target": "https://victim.example.net"},
		"a check":           {"finding_ids": ids, "template_id": "other"},
		"a mode":            {"finding_ids": ids, "mode": "active_check"},
		"an organization":   {"finding_ids": ids, "tenant_id": shared.NewID().String()},
		"no finding":        {"finding_ids": []string{}},
		"not an id":         {"finding_ids": []string{"' OR 1=1"}},
		"too many":          {"finding_ids": slices.Repeat([]string{ids[0]}, retest.MaxBulkRetest+1)},
		"one out of sight":  {"finding_ids": []string{ids[0], shared.NewID().String()}},
		"only out of sight": {"finding_ids": []string{shared.NewID().String()}},
	} {
		if out, isErr := retestCall(t, h, false, args); !isErr || len(r.in) != 0 {
			t.Errorf("%s: error %t, started %d: %v", name, isErr, len(r.in), out)
		}
	}
}

// An API key never asks for a check, and neither does a connection made for
// something else, whatever rights its person has.
func TestRequestRetest_NeedsAConnectionThatWasAllowedIt(t *testing.T) {
	h, r, _, ids := retestTool(t, 1)
	args, _ := json.Marshal(map[string]any{"finding_ids": ids})
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"request_retest","arguments":` + string(args) + `}}`
	key := wtRequest(t, h, false, []string{"findings:verify"}, body)
	if raw, _ := json.Marshal(key); len(r.in) != 0 || strings.Contains(string(raw), "Checks started") {
		t.Errorf("an API key: %s", raw)
	}
	if text, isErr := resultText(wtRequest(t, h, true, []string{"findings:read", "findings:status"}, body)); !isErr || len(r.in) != 0 {
		t.Errorf("without the right: %s", text)
	}
	tool := h.toolNamed("request_retest")
	for scope, ok := range map[mcpoauth.Scope]bool{mcpoauth.ScopeWrite: true, mcpoauth.ScopeFindingsWork: true, mcpoauth.ScopeWork: false, mcpoauth.ScopeRead: false} {
		if e := h.toolGate(connectionWith(t, working(scope), nil, "findings:verify"), wtTenant, tool); (e == nil) != ok {
			t.Errorf("%s: %+v", scope, e)
		}
	}
}

// The words of each code are for a person and name no organization data.
func TestRetestWhyHasPlainWords(t *testing.T) {
	for code, text := range retestWhy {
		if !resultCode.MatchString(code) || text == "" || strings.Contains(text, "%!") {
			t.Errorf("%s: %q", code, text)
		}
	}
}
