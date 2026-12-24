package aiquestion

import (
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

// Read turns what the model wrote into an answer. It never fails: what cannot
// be read is "cannot tell".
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
	if err := json.Unmarshal([]byte(WithoutCodeBlock(content)), &raw); err != nil {
		return Answer{Decided: aicheck.Decided{Verdict: aicheck.CannotTell, Why: aicheck.WhyNoAnswer}}
	}
	quotes := make([]string, 0, len(raw.Reasons))
	for _, r := range raw.Reasons {
		quotes = append(quotes, r.Quote)
	}
	a := Answer{Decided: aicheck.Decide(aicheck.Said{Verdict: raw.Verdict, Quotes: quotes, Sent: q.sent,
		FalsePositivePossible: q.FalsePositivePossible, Orders: q.Orders})}
	for _, m := range raw.Missing {
		if m = q.words(m); m != "" && len(a.Missing) < maxMissing {
			a.Missing = append(a.Missing, m)
		}
	}
	if a.Verdict == aicheck.CannotTell {
		return a
	}
	for _, r := range raw.Reasons {
		if reason, ok := q.reason(r.Text, r.Quote); ok {
			a.Reasons = append(a.Reasons, reason)
		}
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
				return Reason{Text: q.words(text), Quote: string([]rune(p.shown)[from:to]), Field: p.field, From: from, To: to}, true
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
