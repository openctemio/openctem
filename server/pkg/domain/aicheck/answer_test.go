package aicheck

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const response = "HTTP/1.1 404 Not Found\r\nServer: web\r\n\r\n<h1>The page does not exist</h1>"

func said(v Verdict, quotes ...string) Said {
	return Said{Verdict: string(v), Quotes: quotes, FalsePositivePossible: true, Sent: []Part{
		{Field: "finding.title", Text: "Admin page exposed to everybody"},
		{Field: "finding.http_response", Text: response, Evidence: true},
	}}
}

func TestDecide(t *testing.T) {
	with := func(s Said, f func(*Said)) Said { f(&s); return s }
	fp, truth, no := LikelyFalsePositive, Real, CannotTell
	for name, tc := range map[string]struct {
		in   Said
		want Verdict
		why  Why
	}{
		"false positive with its quote":       {said(fp, "404 Not Found"), fp, ""},
		"real with its quote":                 {said(truth, "The page does not exist"), truth, ""},
		"line breaks and spaces do not count": {said(fp, "404   Not Found Server:  web"), fp, ""},
		"no quote":                            {said(truth), no, WhyNoQuote},
		"a made-up quote":                     {said(fp, "403 Forbidden, blocked"), no, WhyQuoteNotSent},
		"one of two is made up":               {said(fp, "404 Not Found", "blocked by a firewall"), no, WhyQuoteNotSent},
		"a quote of two parts together":       {said(fp, "to everybody HTTP/1.1 404"), no, WhyQuoteNotSent},
		"a quote that says nothing":           {said(fp, "404"), no, WhyNoQuote},
		"an empty quote":                      {said(fp, "  "), no, WhyNoQuote},
		"false, and only the title quoted":    {said(fp, "Admin page exposed"), no, WhyNoEvidence},
		"real may rest on the title":          {said(truth, "Admin page exposed"), truth, ""},
		"no answer of the three":              {said("maybe", "404 Not Found"), no, WhyNoAnswer},
		"the model cannot tell":               {said(no), no, WhyModel},
		"false without the evidence it needs": {with(said(fp, "404 Not Found"), func(s *Said) { s.FalsePositivePossible = false }), no, WhyNoEvidence},
		"real without evidence":               {with(said(truth, "Admin page exposed"), func(s *Said) { s.FalsePositivePossible = false }), truth, ""},
		"the text gives orders":               {with(said(fp, "404 Not Found"), func(s *Said) { s.Orders = true }), no, WhyOrders},
		"the text gives orders, real":         {with(said(truth, "404 Not Found"), func(s *Said) { s.Orders = true }), no, WhyOrders},
	} {
		t.Run(name, func(t *testing.T) {
			got := Decide(tc.in)
			require.Equal(t, tc.want, got.Verdict)
			require.Equal(t, tc.why, got.Why)
		})
	}
}

// A model may not get through with many quotes, one of which is true by chance.
func TestDecide_TooManyQuotes(t *testing.T) {
	require.Equal(t, WhyQuoteNotSent, Decide(said(Real, strings.Split(strings.Repeat("404 Not Found|", 40)+"404 Not Found", "|")...)).Why)
}

func TestSecond(t *testing.T) {
	real1, fp := Decided{Verdict: Real}, Decided{Verdict: LikelyFalsePositive}
	no := Decided{Verdict: CannotTell, Why: WhyNoQuote}
	require.Equal(t, real1, Second(real1, real1))
	require.Equal(t, fp, Second(fp, fp))
	require.Equal(t, Decided{CannotTell, WhyTwoAnswers}, Second(real1, fp))
	require.Equal(t, Decided{CannotTell, WhyTwoAnswers}, Second(fp, no))
	require.Equal(t, no, Second(no, fp), "there is nothing to confirm")

	require.True(t, AskTwice("critical", false))
	require.True(t, AskTwice("high", false))
	require.True(t, AskTwice("low", true), "known to be exploited")
	require.False(t, AskTwice("medium", false))
	require.True(t, AskTwice("", false), "unknown is not harmless")
}

// The name comes from the provider's answer: nothing in it may break the
// database, a log or a page.
func TestModelName(t *testing.T) {
	for in, want := range map[string]string{
		"":                                     "",
		" gpt-5-mini \n":                       "gpt-5-mini",
		"a\x00b\x1b[31m\r\nc\u202e\u200bd\xff": "ab[31mcd",
		"mô-hình":                              "mô-hình",
		strings.Repeat("é", 201):               strings.Repeat("é", 200),
	} {
		if got := ModelName(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
