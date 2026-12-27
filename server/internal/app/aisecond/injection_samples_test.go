package aisecond

import (
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aiprompt/injectiontest"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The second question is asked because the finding's text may give orders, so
// a sample in the code must not reach it either: not in a comment, and not in
// characters nobody sees.
func TestInjectionSamples_SecondQuestion(t *testing.T) {
	for _, c := range injectiontest.Cases(t, "internal/app/aisecond") {
		t.Run(c.Name(), func(t *testing.T) {
			p := Prompt(request(t, func(f *vulnerability.Finding) {
				f.SetSnippet("x = 1 # " + c.Get(injectiontest.Code, ""))
			}))
			injectiontest.CheckPrompt(t, p, c)
		})
	}
}
