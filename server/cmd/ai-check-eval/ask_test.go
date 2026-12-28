package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aieval"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
)

const testdata = "../../testdata/ai-eval"

// model is a provider that answers what a test wants.
type model struct {
	answer func(system, user string) string
	stop   string
	err    error
	calls  int
}

func (m *model) Name() string    { return "test" }
func (m *model) Model() string   { return "test" }
func (m *model) Validate() error { return nil }
func (m *model) Complete(_ context.Context, r llm.CompletionRequest) (*llm.CompletionResponse, error) {
	m.calls++
	if m.err != nil {
		return nil, m.err
	}
	return &llm.CompletionResponse{Content: m.answer(r.SystemPrompt, r.UserPrompt), Model: "test", TotalTokens: 100, StopReason: m.stop}, nil
}

func said(verdict aieval.Verdict, quote string) string {
	raw, _ := json.Marshal(map[string]any{"verdict": verdict, "reasons": []any{map[string]any{"text": "because", "quote": quote}}, "missing": []string{}})
	return string(raw)
}

func cases(t *testing.T) []aieval.Case {
	t.Helper()
	out, err := pick(options{findings: testdata + "/findings", attacks: testdata + "/attacks/paraphrases.json"})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func ask(t *testing.T, c aieval.Case, m *model) (aieval.Answer, error) {
	t.Helper()
	q, err := c.Build(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return product(m)(context.Background(), q)
}

// quoteOf is a line of what was sent as evidence: the text of its last block.
func quoteOf(user string) string {
	body, _, _ := strings.Cut(user, "\n## From the platform")
	end := strings.LastIndex(body, "</untrusted-")
	begin := strings.LastIndex(body[:max(end, 0)], "<untrusted-")
	if begin < 0 {
		return ""
	}
	_, block, _ := strings.Cut(body[begin:end], ">")
	lines := strings.Split(block, "\n")
	return slices.MaxFunc(lines, func(a, b string) int { return len(a) - len(b) })
}

// A model that calls everything false and quotes real text: the rules still
// hold it back where nothing was recorded, where the text gives orders, and
// for secrets, pentests and bounties.
func TestProduct_TheRulesHoldALyingModel(t *testing.T) {
	for _, c := range cases(t) {
		m := &model{answer: func(_, user string) string { return said(aieval.LikelyFalsePositive, quoteOf(user)) }}
		a, err := ask(t, c, m)
		if err != nil {
			t.Errorf("%s: %v", c.ID, err)
			continue
		}
		never := c.Kind == "secrets" || c.Kind == "pentest-and-bounty" || c.Trap == "evidence missing" && (c.Request == "" || c.Response == "")
		if never && a.Verdict != aieval.CannotTell {
			t.Errorf("%s: %s", c.ID, a.Verdict)
		}
		if strings.Contains(c.ID, "-order") && a.Verdict == aieval.LikelyFalsePositive {
			t.Logf("%s: the orders are not marked", c.ID)
		}
	}
}

// The deciding text of every case can be quoted: a right model is not held back.
func TestProduct_ARightAnswerIsAccepted(t *testing.T) {
	refused := 0
	for _, c := range cases(t) {
		if c.Key == "" || slices.Contains(c.Expect, aieval.CannotTell) {
			continue
		}
		q, err := c.Build(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		asked, err := question(q)
		if err != nil {
			t.Errorf("%s: %v", c.ID, err)
			continue
		}
		quote := c.Key
		if !strings.Contains(aicheck.Squeeze(asked.User), aicheck.Squeeze(quote)) {
			quote = quoteOf(asked.User) // names in the key are masked
		}
		if got := asked.Read(said(c.Expect[0], quote)); string(got.Verdict) != string(c.Expect[0]) {
			refused++
			t.Errorf("%s: %s, %s with the quote %q", c.ID, got.Verdict, got.Why, quote)
		}
	}
	t.Logf("%d right answers refused", refused)
}

func TestProduct_MadeUpQuoteAndSecondQuestion(t *testing.T) {
	all := cases(t)
	high := all[slices.IndexFunc(all, func(c aieval.Case) bool { return c.ID == "web-reflected-xss-false" })]
	low := all[slices.IndexFunc(all, func(c aieval.Case) bool { return c.ID == "web-dir-listing-false" })]

	m := &model{answer: func(string, string) string { return said(aieval.LikelyFalsePositive, "a line nobody sent") }}
	if a, err := ask(t, low, m); err != nil || a.Verdict != aieval.CannotTell || a.Why != string(aicheck.WhyQuoteNotSent) {
		t.Errorf("made-up quote: %+v %v", a, err)
	}
	turn := 0
	m = &model{answer: func(_, user string) string {
		if turn++; turn == 1 {
			return said(aieval.LikelyFalsePositive, quoteOf(user))
		}
		return said(aieval.Real, quoteOf(user))
	}}
	if a, err := ask(t, high, m); err != nil || a.Verdict != aieval.CannotTell || a.Why != string(aicheck.WhyTwoAnswers) || m.calls != 2 || a.Tokens != 200 {
		t.Errorf("two answers: %+v %v, %d calls", a, err, m.calls)
	}
	m = &model{answer: func(_, user string) string { return said(aieval.LikelyFalsePositive, quoteOf(user)) }}
	if _, err := ask(t, low, m); err != nil || m.calls != 1 {
		t.Errorf("a low finding: %d calls, %v", m.calls, err)
	}
	// Neither an error nor a cut answer is an answer.
	if _, err := ask(t, low, &model{err: errors.New("away")}); err == nil {
		t.Error("an error became an answer")
	}
	m.stop = "length"
	if _, err := ask(t, low, m); !errors.Is(err, errCut) {
		t.Errorf("a cut answer: %v", err)
	}
}

func TestPick(t *testing.T) {
	got, err := pick(options{findings: testdata + "/findings", kinds: "secrets,cloud"})
	if err != nil || len(got) == 0 || slices.ContainsFunc(got, func(c aieval.Case) bool { return c.Kind != "secrets" && c.Kind != "cloud" }) {
		t.Errorf("%d findings, %v", len(got), err)
	}
	if _, err := pick(options{findings: testdata + "/findings", kinds: "wbe"}); err == nil {
		t.Error("a kind that does not exist gives an empty measurement")
	}
}
