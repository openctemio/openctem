package aiquestion

import (
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/codeview/codeviewtest"
	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/safetext/linksample"
)

// SECURITY: neither a link beside, around or inside a secret nor a character nobody
// sees there leaves it readable in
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
			"advice": func(in *Input, s string) {
				in.Finding.SetRemediation(&vulnerability.FindingRemediation{Recommendation: s})
			},
			"code":            func(in *Input, s string) { in.Finding.SetSnippet(s) },
			"lines around it": func(in *Input, s string) { in.Finding.SetContextSnippet(s) },
			"evidence": func(in *Input, s string) {
				in.Evidence = []Text{{Field: aipolicy.FieldFindingResponse, Text: s}}
			},
		} {
			t.Run(name+", "+field, func(t *testing.T) {
				ask := func(text string) string {
					in := Input{
						Finding: finding(t, vulnerability.FindingSourceDAST, "title", "text", ""),
						Ceiling: aipolicy.ClassRestricted,
						Masker:  masker,
					}
					put(&in, text)
					in.Hidden = codeviewtest.Loaded(t, nil, in.Finding)
					q, err := New(in)
					if err != nil {
						t.Fatal(err)
					}
					return q.User
				}
				linksample.Check(t, ask)
				linksample.CheckUnseen(t, ask)
			})
		}
	}
}
