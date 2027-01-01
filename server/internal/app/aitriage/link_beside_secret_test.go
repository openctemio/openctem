package aitriage

import (
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/safetext/linksample"
)

// SECURITY: a link beside, around or inside a secret never leaves it readable.
func TestTriagePrompt_LinkBesideASecret(t *testing.T) {
	finding := func(text string) *vulnerability.Finding {
		f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceDAST, "tool", vulnerability.SeverityHigh, "m")
		if err != nil {
			t.Fatal(err)
		}
		f.SetTitle("title")
		f.SetDescription(text)
		return f
	}
	s := &AITriageService{}
	prompt := func(text string) string {
		p, _, _ := s.buildTriagePromptSafe(finding(text), aipolicy.ClassRestricted, nil, known{hidden: noLeaks(finding(text))})
		return p
	}
	linksample.Check(t, prompt)
	linksample.CheckUnseen(t, prompt)
}
