package aiquestion

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

const (
	maxText    = 1000 // characters of a reason and of what is missing
	maxMissing = 10
)

// Reason is one accepted reason. Its quote stands in what was sent.
type Reason struct {
	Text  string         `json:"text"`
	Quote string         `json:"quote"`
	Field aipolicy.Field `json:"field"`
	// From and To are the place of the quote in the field, in characters. Both 0:
	// the quote holds, and its place is not known.
	From int `json:"from"`
	To   int `json:"to"`
}

// Answer is what the platform keeps of a model's answer.
type Answer struct {
	aicheck.Decided
	Reasons []Reason
	Missing []string
}

// Until lets the reading of an answer end with ctx. What was read then is no answer.
func (q *Question) Until(ctx context.Context) {
	if q.unmask != nil {
		q.unmask.Until(ctx)
	}
}

// Read turns what the model wrote into an answer. It never fails: what cannot
// be read is "cannot tell" with the reason WhyNoAnswer. That is no answer of the
// model, and nobody may take it for one.
func (q *Question) Read(content string) Answer {
	if q.ValueHidden {
		return Answer{Decided: aicheck.Decided{Verdict: aicheck.CannotTell, Why: aicheck.WhyValueHidden}}
	}
	var raw struct {
		Verdict string `json:"verdict"`
		Reasons []struct {
			Text  string `json:"text"`
			Quote string `json:"quote"`
		} `json:"reasons"`
		Missing []string `json:"missing"`
	}
	object, ok := oneObject(content)
	if !ok || json.Unmarshal([]byte(object), &raw) != nil {
		return Answer{Decided: aicheck.Decided{Verdict: aicheck.CannotTell, Why: aicheck.WhyNoAnswer}}
	}
	quotes := make([]string, 0, len(raw.Reasons))
	for _, r := range raw.Reasons {
		quotes = append(quotes, r.Quote)
	}
	a := Answer{Decided: aicheck.Decide(aicheck.Said{Verdict: raw.Verdict, Quotes: quotes, Sent: q.sent,
		FalsePositivePossible: q.FalsePositivePossible, Orders: q.Orders})}
	if a.Why == aicheck.WhyNoEvidence && q.FewLines {
		a.Why = aicheck.WhyTooFewLines
	}
	for _, m := range raw.Missing {
		if m = q.words(m); m != "" && len(a.Missing) < maxMissing {
			a.Missing = append(a.Missing, m)
		}
	}
	if a.Verdict == aicheck.CannotTell {
		return a
	}
	why := false
	for _, r := range raw.Reasons {
		if reason, ok := q.reason(r.Text, r.Quote); ok {
			a.Reasons = append(a.Reasons, reason)
			why = why || reason.Text != ""
		}
	}
	if !why || q.unmask.Unread() { // quotes alone do not say why
		return Answer{Decided: aicheck.Decided{Verdict: aicheck.CannotTell, Why: aicheck.WhyNoAnswer}}
	}
	return a
}

// reason finds the quote in what a person sees. Evidence comes before the words
// of the tool.
func (q *Question) reason(text, quote string) (Reason, bool) {
	plain, _ := q.unmask.Unmask(quote)
	for _, evidence := range []bool{true, false} {
		for _, p := range q.parts {
			if p.evidence != evidence {
				continue
			}
			if from, to, ok := aicheck.Find(p.shown, plain); ok {
				// SECURITY: the text a person sees can hold a value the model got.
				return Reason{Text: q.words(text), Quote: q.unmask.WithoutSent(string([]rune(p.shown)[from:to])), Field: p.field, From: from, To: to}, true
			}
		}
	}
	// A value the mask took out for good cannot be shown in its place.
	for _, p := range q.sent {
		if _, _, ok := aicheck.Find(p.Text, quote); ok {
			return Reason{Text: q.words(text), Quote: aicheck.Squeeze(plain), Field: aipolicy.Field(p.Field)}, true
		}
	}
	return Reason{}, false
}

// words are the model's own words, for a person to read.
func (q *Question) words(s string) string {
	s, _ = safetext.CleanForModel(s)
	s, _ = q.unmask.Unmask(s)
	r := []rune(strings.TrimSpace(s))
	return string(r[:min(len(r), maxText)])
}

// oneObject finds the one JSON object in what the model wrote; words may stand
// around it. SECURITY: with a second one, or a second verdict in it, nobody knows
// which the model means, and one of them can be copied from a finding.
func oneObject(content string) (string, bool) {
	s := strings.TrimSpace(WithoutCodeBlock(content))
	at := strings.IndexByte(s, '{')
	if at < 0 || at > 0 && json.Valid([]byte(s)) { // a list, a text
		return "", false
	}
	d := json.NewDecoder(strings.NewReader(s[at:]))
	var object json.RawMessage
	if d.Decode(&object) != nil || strings.Contains(s[at+int(d.InputOffset()):], "{") {
		return "", false
	}
	return string(object), verdicts(object) == 1
}

// verdicts counts the names of an object that are read as its verdict.
func verdicts(object json.RawMessage) (n int) {
	d := json.NewDecoder(bytes.NewReader(object))
	_, _ = d.Token() // the brace; the object was read before
	for d.More() {
		name, err := d.Token()
		var value json.RawMessage
		if err != nil || d.Decode(&value) != nil {
			return 0
		}
		if s, ok := name.(string); ok && strings.EqualFold(s, "verdict") {
			n++
		}
	}
	return n
}

// WithoutCodeBlock takes the code marks a model puts around its JSON away.
func WithoutCodeBlock(s string) string {
	s = strings.TrimSpace(s)
	if rest, ok := strings.CutPrefix(s, "```"); ok {
		if rest, ok = strings.CutSuffix(rest, "```"); ok {
			return strings.TrimPrefix(rest, "json")
		}
	}
	return s
}
