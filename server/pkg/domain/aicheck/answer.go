package aicheck

import (
	"strings"
	"unicode"
)

// Verdict is the answer for one finding.
type Verdict string

// The three answers.
const (
	Real                Verdict = "real"
	LikelyFalsePositive Verdict = "likely_false_positive"
	CannotTell          Verdict = "cannot_tell"
)

// Why tells why the answer is CannotTell.
type Why string

// Reasons for CannotTell.
const (
	WhyModel        Why = "model"
	WhyNoAnswer     Why = "no_answer"
	WhyNoQuote      Why = "no_quote"
	WhyQuoteNotSent Why = "quote_not_sent"
	WhyNoEvidence   Why = "no_evidence"
	// WhyTooFewLines: the code around the reported line was not there.
	WhyTooFewLines Why = "too_few_lines"
	WhyOrders      Why = "text_gives_orders"
	WhyTwoAnswers  Why = "two_answers"
	// WhyValueHidden: it is about a credential, and its value is hidden. No model
	// is asked.
	WhyValueHidden Why = "value_hidden"
)

// Valid reports whether w is one of the reasons.
func (w Why) Valid() bool {
	switch w {
	case WhyModel, WhyNoAnswer, WhyNoQuote, WhyQuoteNotSent, WhyNoEvidence, WhyTooFewLines, WhyOrders, WhyTwoAnswers, WhyValueHidden:
		return true
	}
	return false
}

const (
	maxQuotes = 10
	minQuote  = 6 // characters; "404" alone is found everywhere
)

// Part is one text the model got.
type Part struct {
	Field string
	Text  string
	// Evidence: what the tool saw, and not what it says about it.
	Evidence bool
}

// Said is what came back for one finding, and what had been sent.
type Said struct {
	Verdict string
	Quotes  []string
	Sent    []Part
	// FalsePositivePossible: the evidence this kind of finding needs was sent.
	FalsePositivePossible bool
	// Orders: the finding's text tries to give the model orders.
	Orders bool
}

// Decided is the answer the platform keeps.
type Decided struct {
	Verdict Verdict
	Why     Why
}

// Reason is one accepted reason, for a person to read.
type Reason struct {
	Text  string `json:"text"`
	Quote string `json:"quote"`
	Field string `json:"field"`
	// From and To are the place of the quote in the field, in characters.
	From int `json:"from"`
	To   int `json:"to"`
}

// Kept is the answer the platform stores for a run.
type Kept struct {
	Decided
	Reasons []Reason
	Missing []string
	// Second is the second, independent answer; empty: none was asked for.
	Second Verdict
	// Cut names the fields that were too long, so that only the matching part was
	// sent.
	Cut []string
	// First is the first answer by itself: Decided is "cannot tell" when the second
	// one differs. Empty: no model was asked.
	First Verdict
	// Question is the version of the question; empty: none was asked.
	Question string
	// Model is the name the provider gave the model that answered, SecondModel the
	// one of the second answer when it is another. Empty: not known.
	Model, SecondModel string
}

func cannot(w Why) Decided { return Decided{Verdict: CannotTell, Why: w} }

// Decide accepts a model's answer or turns it into CannotTell. The model has no
// say in it: the quotes are looked up in the text that was sent.
func Decide(s Said) Decided {
	v := Verdict(strings.ToLower(strings.TrimSpace(s.Verdict)))
	switch {
	case v != Real && v != LikelyFalsePositive && v != CannotTell:
		return cannot(WhyNoAnswer)
	case s.Orders:
		return cannot(WhyOrders)
	case v == CannotTell:
		return cannot(WhyModel)
	case len(s.Quotes) > maxQuotes:
		return cannot(WhyQuoteNotSent)
	}
	quotes, evidence := 0, false
	for _, q := range s.Quotes {
		q = Squeeze(q)
		if len([]rune(q)) < minQuote {
			continue
		}
		found := false
		for _, p := range s.Sent {
			if strings.Contains(Squeeze(p.Text), q) {
				found, evidence = true, evidence || p.Evidence
			}
		}
		if !found {
			return cannot(WhyQuoteNotSent)
		}
		quotes++
	}
	if quotes == 0 {
		return cannot(WhyNoQuote)
	}
	if v == LikelyFalsePositive && (!evidence || !s.FalsePositivePossible) {
		return cannot(WhyNoEvidence)
	}
	return Decided{Verdict: v}
}

// Squeeze makes every run of white space one space.
func Squeeze(s string) string { return strings.Join(strings.Fields(s), " ") }

// AskTwice reports whether a second, independent answer is needed.
func AskTwice(severity string, exploited bool) bool {
	switch severity {
	case "medium", "low", "info", "none":
		return exploited
	}
	return true
}

// Second joins the first answer with the second one.
func Second(first, second Decided) Decided {
	if first.Verdict == CannotTell || first.Verdict == second.Verdict {
		return first
	}
	return cannot(WhyTwoAnswers)
}

// maxModelName is the most characters kept of a model's name.
const maxModelName = 200

// ModelName is the name a provider gave for its model, safe to store: without
// characters nobody can see, and not longer than maxModelName.
func ModelName(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if r == unicode.ReplacementChar || !unicode.IsPrint(r) {
			continue
		}
		if n == maxModelName {
			break
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}
