package assistant

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	assistantdom "github.com/openctemio/openctem/server/pkg/domain/assistant"
)

// Scenarios of docs/specs/in-product-assistant.md, named by requirement.

// R7: a secret typed into the question is masked before it is sent or stored.
func TestSpec_R7_SecretInTheQuestion(t *testing.T) {
	const secret = "ghp_A1b2C3d4A1b2C3d4A1b2C3d4A1b2C3d4A1b2"
	r := newRig(t, answer("ok"))
	conv, err := r.svc.StartConversation(context.Background(), r.caller, "Is "+secret+" leaked?")
	if err != nil {
		t.Fatal(err)
	}
	r.conv = conv.ID.String()
	r.ask(t, context.Background(), "Is "+secret+" leaked?")
	if strings.Contains(r.model.all(), secret) {
		t.Error("the secret was sent")
	}
	if strings.Contains(r.repo.msgs[0].Content, secret) || strings.Contains(conv.Title, secret) {
		t.Errorf("the secret was stored: %q, title %q", r.repo.msgs[0].Content, conv.Title)
	}
	if !strings.Contains(r.repo.msgs[0].Content, "leaked?") {
		t.Errorf("the rest of the question is lost: %q", r.repo.msgs[0].Content)
	}
}

// R14: an answer the provider did not finish is stored as failed and does not
// count against the person's limit.
func TestSpec_R14_ProviderFailureIsNotCounted(t *testing.T) {
	for name, fail := range map[string]func(*rig) string{
		"error":   func(r *rig) string { r.model.err = errors.New("502"); return EndProvider },
		"timeout": func(r *rig) string { r.model.block, r.svc.runTimeout = true, 50*time.Millisecond; return EndTimeout },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, answer("ok"))
			r.org.set.HourlyLimit = 1
			want := fail(r)
			msg, reason := r.ask(t, context.Background(), "q")
			if reason != want || msg.Status != assistantdom.StatusFailed || r.repo.msgs[1].Status != assistantdom.StatusFailed {
				t.Fatalf("reason %q, status %s", reason, msg.Status)
			}
			r.model.err, r.model.block, r.svc.runTimeout = nil, false, RunTimeout
			if msg, _ := r.ask(t, context.Background(), "again"); msg.Status != assistantdom.StatusComplete {
				t.Fatalf("status %s", msg.Status)
			}
			if _, err := r.svc.Begin(context.Background(), AskInput{Caller: r.caller, ConversationID: r.conv, Question: "third"}, r.who); err == nil {
				t.Fatal("the answered question must count")
			}
		})
	}
}

// R10: an answer from part of the data says so, live and when reopened.
func TestSpec_R10_PartOfTheData(t *testing.T) {
	row := `{"id":"` + findingA + `","title":"Outdated OpenSSL"}`
	for name, tc := range map[string]struct {
		result string
		want   bool
	}{
		"more rows":  {`{"total":40,"page":1,"limit":1,"untrusted_data":{"findings":[` + row + `]}}`, true},
		"last page":  {`{"total":26,"page":2,"limit":25,"untrusted_data":{"findings":[` + row + `]}}`, true},
		"everything": {`{"total":1,"page":1,"limit":25,"untrusted_data":{"findings":[` + row + `]}}`, false},
		"capped":     {`{"total":1,"total_capped":true,"untrusted_data":{"assets":[]}}`, true},
		"section":    {`{"untrusted_data":{"findings":{"open":30,"top":[` + row + `],"more":true}}}`, true},
		"cut to fit": {`{"total":1,"untrusted_data":{"findings":[{"id":"` + findingA + `","title":"x","description":"` + strings.Repeat("long ", 30000) + `"}]}}`, true},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, tool("list_findings", `{}`), answer("Here."))
			r.who.results["list_findings"] = tc.result
			msg, _ := r.ask(t, context.Background(), "q")
			view, err := r.svc.Conversation(context.Background(), r.caller, r.conv, r.who)
			if err != nil {
				t.Fatal(err)
			}
			if msg.PartOfData != tc.want || view.Messages[1].PartOfData != tc.want {
				t.Fatalf("live %v, reopened %v, want %v", msg.PartOfData, view.Messages[1].PartOfData, tc.want)
			}
		})
	}
}

// R18: what the lists leave out by default is said, live and when reopened.
func TestSpec_R18_LeftOutByDefault(t *testing.T) {
	for result, want := range map[string]bool{
		`{"open":5,"left_out":{"informational":3,"compliance_checks":0}}`: true,
		`{"open":5,"left_out":{"informational":0,"compliance_checks":0}}`: false,
	} {
		r := newRig(t, tool("finding_stats", `{}`), answer("5 are open."))
		r.who.results["finding_stats"] = result
		msg, _ := r.ask(t, context.Background(), "q")
		view, err := r.svc.Conversation(context.Background(), r.caller, r.conv, r.who)
		if err != nil {
			t.Fatal(err)
		}
		if msg.LeftOut != want || view.Messages[1].LeftOut != want {
			t.Errorf("%s: live %v, reopened %v", result, msg.LeftOut, view.Messages[1].LeftOut)
		}
	}
}
