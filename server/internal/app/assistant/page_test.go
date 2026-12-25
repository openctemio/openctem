package assistant

import (
	"context"
	"errors"
	"strings"
	"testing"

	assistantdom "github.com/openctemio/openctem/server/pkg/domain/assistant"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A question is stored with what it was about, and the model gets it with the
// question when the conversation goes on elsewhere.
func TestAsk_EachQuestionKeepsWhatItWasAbout(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, answer("It is open."))
	ask := func(q string, p Page) string {
		t.Helper()
		run, err := r.svc.Begin(ctx, AskInput{Caller: r.caller, ConversationID: r.conv, Question: q, Page: p}, r.who)
		if err != nil {
			t.Fatal(err)
		}
		if _, reason, err := run.Execute(ctx, func(Progress) {}); err != nil || reason != "" {
			t.Fatalf("reason %q, err %v", reason, err)
		}
		return r.model.sent[len(r.model.sent)-1].UserPrompt
	}
	ask("Is it open?", Page{Type: RefFinding, ID: findingA})
	ask("How many are there?", Page{Filter: "severity=high"})
	got := ask("And this one?", Page{Type: RefFinding, ID: findingB})

	want := []string{
		"Open then: finding " + findingA + "\nQuestion: Is it open?",
		"Open then: the findings list, filtered by severity=high\nQuestion: How many are there?",
		"The person has this open: finding " + findingB,
	}
	at := 0
	for _, w := range want {
		i := strings.Index(got[at:], w)
		if i < 0 {
			t.Fatalf("missing or out of order: %q in\n%s", w, got)
		}
		at += i
	}
	if p := r.repo.msgs[0].Page; p != "finding "+findingA {
		t.Errorf("stored page %q", p)
	}
	// An answer is about its question; it has no page of its own.
	if p := r.repo.msgs[1].Page; p != "" {
		t.Errorf("the answer has the page %q", p)
	}
}

func TestBegin_AFilterTooLongIsRefused(t *testing.T) {
	r := newRig(t)
	_, err := r.svc.Begin(context.Background(), AskInput{Caller: r.caller, ConversationID: r.conv, Question: "q",
		Page: Page{Filter: strings.Repeat("a", assistantdom.MaxPageRunes)}}, r.who)
	if !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("err %v", err)
	}
}
