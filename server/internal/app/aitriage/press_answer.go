package aitriage

import (
	"encoding/json"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/aiquestion"
	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// PressAnswer is the answer of a press: one of the three a check gives
// (docs/specs/ai-check-findings.md, R24).
type PressAnswer struct {
	Verdict string           `json:"verdict" enums:"real,likely_false_positive,cannot_tell"`
	Why     string           `json:"why,omitempty"`
	Reasons []aicheck.Reason `json:"reasons,omitempty"`
	Missing []string         `json:"missing,omitempty"`
	// Cut names what was too long, so that only the matching part was sent.
	Cut []string `json:"cut,omitempty"`
}

// falsePositiveLean is the likelihood from which an analysis leans to "false".
const falsePositiveLean = 0.5

// opinion is what an analysis and the questions after it said.
type opinion struct {
	likelihood float64
	// content is the model's own answer, before real values go back in.
	content string
	// orders: a text of the finding tries to give the model orders.
	orders bool
	// differs: asked again without the finding's own text, the model disagreed.
	differs bool
	// looked is the answer from what was recorded; nil: not asked, or no answer.
	looked *aicheck.Kept
	// recorded is the evidence the first question held.
	recorded []aiquestion.Text
	// leaks is where the leaked secrets of the finding's files are.
	leaks codeview.Hidden
}

// pressAnswer decides the answer from what the model said. "Real" needs a quote
// that was sent. "Likely false positive" needs the second look at what was
// recorded to say the same.
func pressAnswer(f *vulnerability.Finding, ceiling aipolicy.Class, m *aimask.Masker, o opinion) aicheck.Kept {
	cannot := func(w aicheck.Why) aicheck.Kept {
		out := aicheck.Kept{Decided: aicheck.Decided{Verdict: aicheck.CannotTell, Why: w}}
		if o.looked != nil {
			out.Missing, out.Cut = o.looked.Missing, o.looked.Cut
		}
		return out
	}
	switch {
	case o.orders:
		return cannot(aicheck.WhyOrders)
	case o.likelihood < falsePositiveLean:
		return realBecause(f, ceiling, m, o)
	case o.differs:
		return cannot(aicheck.WhyTwoAnswers)
	case o.looked == nil:
		return cannot(aicheck.WhyNoAnswer)
	case o.looked.Verdict == aicheck.Real:
		return cannot(aicheck.WhyTwoAnswers)
	}
	return *o.looked
}

// realBecause reads what the analysis quoted for a real finding, the way the
// answer to a check's question is read.
func realBecause(f *vulnerability.Finding, ceiling aipolicy.Class, m *aimask.Masker, o opinion) aicheck.Kept {
	var said struct {
		Because []struct {
			Text  string `json:"text"`
			Quote string `json:"quote"`
		} `json:"real_because"`
	}
	none := aicheck.Kept{Decided: aicheck.Decided{Verdict: aicheck.CannotTell, Why: aicheck.WhyNoQuote}}
	if err := json.Unmarshal([]byte(aiquestion.WithoutCodeBlock(o.content)), &said); err != nil || len(said.Because) == 0 {
		return none
	}
	q, err := aiquestion.New(aiquestion.Input{Finding: f, Ceiling: ceiling, Masker: m, Hidden: o.leaks, Evidence: o.recorded})
	if err != nil {
		return none
	}
	again, err := json.Marshal(map[string]any{"verdict": aicheck.Real, "reasons": said.Because})
	if err != nil {
		return none
	}
	return keptOf(q, q.Read(string(again)))
}

// keptOf is what the platform stores of an answer.
func keptOf(q *aiquestion.Question, a aiquestion.Answer) aicheck.Kept {
	out := aicheck.Kept{Decided: a.Decided, Missing: a.Missing, Cut: q.Cut}
	for _, r := range a.Reasons {
		out.Reasons = append(out.Reasons, aicheck.Reason{Text: r.Text, Quote: r.Quote, Field: string(r.Field), From: r.From, To: r.To})
	}
	if len(out.Missing) == 0 && (out.Why == aicheck.WhyNoEvidence || out.Why == aicheck.WhyTooFewLines) {
		for _, field := range q.Needs {
			out.Missing = append(out.Missing, string(field))
		}
	}
	return out
}

// written is the answer as it is stored with the run.
func written(k aicheck.Kept) string {
	b, err := json.Marshal(PressAnswer{Verdict: string(k.Verdict), Why: string(k.Why), Reasons: k.Reasons, Missing: k.Missing, Cut: k.Cut})
	if err != nil {
		return ""
	}
	return string(b)
}

// answerOf reads it; nil for a run from before there were answers.
func answerOf(stored string) *PressAnswer {
	var a PressAnswer
	if stored == "" || json.Unmarshal([]byte(stored), &a) != nil || a.Verdict == "" {
		return nil
	}
	return &a
}
