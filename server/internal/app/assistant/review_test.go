package assistant

import (
	"context"
	"strings"
	"testing"
	"time"

	assistantdom "github.com/openctemio/openctem/server/pkg/domain/assistant"
)

const scanA = "01a12aa1-8071-74f1-999a-9de298f5b7c1"

// R7: a sensor or a scan is often called after a host or a customer. Neither
// name reaches the provider, now or as part of an earlier answer.
func TestNames_OfSensorsAndScansAreMasked(t *testing.T) {
	for tool_, tc := range map[string]struct{ list, ref, name string }{
		"list_sensors": {"sensors", RefSensor, "edge-hanoi-dc1"},
		"list_scans":   {"scans", RefScan, "scan-acme-prod"},
	} {
		r := newRig(t, tool(tool_, `{}`), answer("See [["+tc.ref+":"+scanA+"]] called "+tc.name+"."))
		r.who.results[tool_] = `{"total":1,"untrusted_data":{"` + tc.list + `":[{"id":"` + scanA + `","name":"` + tc.name + `","description":"Runs on ` + tc.name + `."}]}}`
		r.who.perms[tool_] = true
		r.who.readable[Ref{Type: tc.ref, ID: scanA}] = tc.name
		if msg, reason := r.ask(t, context.Background(), "What runs?"); reason != "" || msg.Content == "" {
			t.Fatalf("%s: %q %+v", tool_, reason, msg)
		}
		r.ask(t, context.Background(), "And "+tc.name+"?")
		if strings.Contains(r.model.all(), tc.name) {
			t.Errorf("%s: the name reached the provider", tool_)
		}
	}
}

// R6: a number has no record to check, so a reopened answer says that it is
// from then, and the model is told to read again.
func TestReopen_NumbersAreFromThen(t *testing.T) {
	for name, tc := range map[string]struct {
		turns []func(string) string
		want  bool
	}{
		"a number":            {[]func(string) string{tool("finding_stats", `{}`), answer("40 are open.")}, true},
		"no number, no count": {[]func(string) string{tool("finding_stats", `{}`), answer("Some are open.")}, false},
		"product help":        {[]func(string) string{tool(HelpTool, `{"query":"add sensor"}`), answer("Follow 3 steps.")}, false},
	} {
		r := newRig(t, append(tc.turns, answer("ok"))...)
		r.who.results["finding_stats"], r.who.perms["finding_stats"] = `{"open":40}`, true
		if msg, _ := r.ask(t, context.Background(), "How many?"); msg.EarlierNumbers {
			t.Errorf("%s: a new answer is not from then", name)
		}
		view, err := r.svc.Conversation(context.Background(), r.caller, r.conv, r.who)
		if err != nil || view.Messages[1].EarlierNumbers != tc.want {
			t.Errorf("%s: %+v %v", name, view.Messages, err)
		}
		if !strings.Contains(r.model.sent[0].SystemPrompt, "Numbers in earlier answers are from then") {
			t.Errorf("%s: the model is not told", name)
		}
	}
}

// R15: a conversation nobody asked in goes after an hour; the first question
// gives it the organization's retention.
func TestStart_AnEmptyConversationGoesSoon(t *testing.T) {
	r := newRig(t, answer("ok"))
	c, err := r.svc.StartConversation(context.Background(), r.caller, "Hello")
	if err != nil {
		t.Fatal(err)
	}
	if left := c.ExpiresAt.Sub(c.CreatedAt); left != time.Hour {
		t.Errorf("an empty conversation is kept %s", left)
	}
	if got := expiry(c.CreatedAt, assistantdom.DefaultSettings()).Sub(c.CreatedAt); got < 29*24*time.Hour {
		t.Errorf("one with a question is kept %s", got)
	}
}
