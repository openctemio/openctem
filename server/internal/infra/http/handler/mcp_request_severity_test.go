package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

var _ = registerMCPArea(mcpArea{
	twins: map[string]mcpTwin{"request_severity": {routes: []string{"PATCH /api/v1/findings/{id}/severity"}}},
	writes: map[string]string{"request_severity": "findings:severity, as the REST route; a connection with mcp:write or mcp:findings.work only; OAuth person only; " +
		"one finding the person sees (data scope, campaign and AI limits checked here); pentest findings refused; what lowers the severity applies only where the " +
		"approval policy lets this person decide alone, otherwise it files the request the page files, and a second person decides it on the page"},
	args: map[string]any{"request_severity": requestSeverityArgs{}},
	questions: []findQuestion{
		{"raise the severity of this finding", "request_severity"},
		{"the severity is wrong", "request_severity"},
		{"hạ mức độ của phát hiện này", "request_severity"},
		{"mức độ nghiêm trọng này sai", "request_severity"},
	},
	setup: func(h *MCPHandler) { h.SetSeverityTool(&fakeSeverities{}) },
})

// fakeSeverities plans and makes the change of the test.
type fakeSeverities struct {
	plan finding.SeverityPlan
	err  error
	made []finding.ChangeSeverityInput
}

func (f *fakeSeverities) PlanFindingSeverity(context.Context, finding.ChangeSeverityInput) (finding.SeverityPlan, error) {
	return f.plan, f.err
}

func (f *fakeSeverities) ChangeFindingSeverity(_ context.Context, in finding.ChangeSeverityInput) (*finding.SeverityChangeResult, error) {
	f.made = append(f.made, in)
	res := &finding.SeverityChangeResult{Finding: f.plan.Finding, Applied: !f.plan.Waits}
	if f.plan.Waits {
		res.Request = &vulnerability.SeverityRequest{ID: shared.NewID()}
	}
	return res, f.err
}

// severityTool is the tool over one medium finding that would go to to.
func severityTool(t *testing.T, to vulnerability.Severity, waits bool) (*MCPHandler, *fakeSeverities, *fakeConfirmer, string) {
	t.Helper()
	f := makeScannerFinding(t)
	h, conf := newTestMCP(&fakeFindingReader{finding: f, set: map[shared.ID]*vulnerability.Finding{f.ID(): f}}), &fakeConfirmer{}
	s := &fakeSeverities{plan: finding.SeverityPlan{Finding: f, To: to, Waits: waits, Nothing: to == f.Severity()}}
	h.SetWriteTools(conf, &fakeCommenter{})
	h.SetSeverityTool(s)
	return h, s, conf, f.ID().String()
}

func severityCall(t *testing.T, h *MCPHandler, asks bool, id, severity, reason string) (map[string]any, string, bool) {
	t.Helper()
	args, err := json.Marshal(map[string]any{"finding_id": id, "severity": severity, "reason": reason})
	if err != nil {
		t.Fatal(err)
	}
	text, isErr := resultText(wtRequestAs(t, h, true, asks, []string{"findings:severity", "findings:request"},
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"request_severity","arguments":`+string(args)+`}}`))
	var out map[string]any
	_ = json.Unmarshal([]byte(text), &out)
	return out, text, isErr
}

// A waiting request says first that nothing has changed, and gives no change
// to take back.
func TestRequestSeverity_AWaitingRequestSaysNothingHasChanged(t *testing.T) {
	h, s, _, id := severityTool(t, vulnerability.SeverityLow, true)
	out, text, isErr := severityCall(t, h, false, id, "low", "behind the proxy")
	say, _ := out[fieldSay].(string)
	if isErr || out[fieldState] != answerWaiting || !strings.HasPrefix(say, sayNotDoneYet+"The severity has not changed.") {
		t.Fatalf("%s", text)
	}
	if out["severity"] != "medium" || out["requested_severity"] != "low" || out["status"] != "requested" || out["request_id"] == nil ||
		out[fieldChangeID] != nil || !strings.Contains(fmt.Sprint(out[answerNext]), "unchanged") {
		t.Errorf("%s", text)
	}
	if len(s.made) != 1 || !s.made[0].RequestOnly || s.made[0].TenantID != wtTenant || s.made[0].ActorID != wtUser || s.made[0].Audit.ActorID != wtUser {
		t.Errorf("made %+v", s.made)
	}
}

// A raise applies at once, or after the press where the person is asked.
func TestRequestSeverity_ARaiseApplies(t *testing.T) {
	h, s, _, id := severityTool(t, vulnerability.SeverityHigh, false)
	out, text, isErr := severityCall(t, h, false, id, "high", "open to the internet")
	if isErr || out[fieldState] != answerDone || out["status"] != "applied" || out["old_severity"] != "medium" {
		t.Fatalf("%s", text)
	}
	if len(s.made) != 1 || s.made[0].RequestOnly || s.made[0].Restore || s.made[0].Severity != "high" || s.made[0].Reason != "open to the internet" {
		t.Errorf("made %+v", s.made)
	}

	h, s, conf, id := severityTool(t, vulnerability.SeverityHigh, false)
	out, text, _ = severityCall(t, h, true, id, "high", "open to the internet")
	if out["status"] != statusConfirmationRequired || len(s.made) != 0 || conf.last == "" {
		t.Fatalf("asks first: %s", text)
	}
}

// The page of a change that would only file a request says so.
func TestRequestSeverity_ThePageSaysThatItWaits(t *testing.T) {
	for waits, asks := range map[bool]int{true: 1, false: 0} {
		h, _, _, id := severityTool(t, vulnerability.SeverityLow, waits)
		raw, _ := json.Marshal(map[string]any{"finding_id": id, "severity": "low", "reason": "behind the proxy"})
		c, err := h.planSeverity(runsAtOnceCtx(), wtTenant, raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		if c.View.Act != actSeverity || c.View.Asks != asks || c.Items[0].Asks != waits || c.View.Text != "behind the proxy" ||
			len(c.View.Fields) != 1 || c.View.Fields[0].Old[0].Value != "medium" || c.View.Fields[0].New.Value != "low" {
			t.Errorf("waits %v: %+v", waits, c.View)
		}
	}
}

func TestRequestSeverity_Refuses(t *testing.T) {
	for name, c := range map[string]struct{ severity, reason, says string }{
		"no reason":           {"high", "  ", "reason must say why"},
		"an unknown severity": {"urgent", "x", "severity must be one of"},
	} {
		h, s, _, id := severityTool(t, vulnerability.SeverityHigh, false)
		if _, text, isErr := severityCall(t, h, false, id, c.severity, c.reason); !isErr || !strings.Contains(text, c.says) || len(s.made) != 0 {
			t.Errorf("%s: %s", name, text)
		}
	}

	h, s, _, id := severityTool(t, vulnerability.SeverityMedium, false)
	if out, text, _ := severityCall(t, h, false, id, "medium", "x"); out[fieldState] != answerNothingChanged || len(s.made) != 0 {
		t.Errorf("already so: %s", text)
	}

	f := makePentestFinding(t)
	h = newTestMCPWithPentest(&fakeFindingReader{finding: f}, &fakePentestReader{})
	s = &fakeSeverities{plan: finding.SeverityPlan{Finding: f, To: vulnerability.SeverityHigh}}
	h.SetWriteTools(&fakeConfirmer{}, &fakeCommenter{})
	h.SetSeverityTool(s)
	if _, text, isErr := severityCall(t, h, false, f.ID().String(), "high", "x"); !isErr || len(s.made) != 0 {
		t.Errorf("a pentest finding: %s", text)
	}
}

// What a waiting change answers keeps its counts on the page.
func TestMadeInPart_KeepsTheCountsOfAWaitingChange(t *testing.T) {
	res := &ActResult{}
	res.madeInPart(json.RawMessage(`{"state":"` + answerWaiting + `","counts":{"asked":1}}`))
	if !reflect.DeepEqual(res.Counts, map[string]int{outcomeAsked: 1}) {
		t.Errorf("%+v", res)
	}
}
