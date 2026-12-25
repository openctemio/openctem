package aiquestion

import (
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/safetext/linksample"
)

// SECURITY: a link beside, around or inside a secret never leaves it readable in
// the question of a check, whichever text of the finding holds it.
func TestQuestion_LinkBesideASecret(t *testing.T) {
	for name, policy := range map[string]aimask.Policy{"full": aimask.FullPolicy(), "real data": aimask.RealPolicy(false)} {
		masker, err := aimask.New(make([]byte, aimask.KeySize), policy)
		if err != nil {
			t.Fatal(err)
		}
		for field, put := range map[string]func(*Input, string){
			"title":       func(in *Input, s string) { in.Finding.SetTitle(s) },
			"description": func(in *Input, s string) { in.Finding.SetDescription(s) },
			"parameter":   func(in *Input, s string) { in.Parameter = s },
			"evidence": func(in *Input, s string) {
				in.Evidence = []Text{{Field: aipolicy.FieldFindingResponse, Text: s}}
			},
		} {
			t.Run(name+", "+field, func(t *testing.T) {
				linksample.Check(t, func(text string) string {
					in := Input{
						Finding: finding(t, vulnerability.FindingSourceDAST, "title", "text", ""),
						Ceiling: aipolicy.ClassRestricted,
						Masker:  masker,
					}
					put(&in, text)
					q, err := New(in)
					if err != nil {
						t.Fatal(err)
					}
					return q.User
				})
			})
		}
	}
}
