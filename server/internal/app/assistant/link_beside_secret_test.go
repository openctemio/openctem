package assistant

import (
	"encoding/json"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/safetext/linksample"
)

// SECURITY: a link beside, around or inside a secret never leaves it readable.
func TestQuestion_LinkBesideASecret(t *testing.T) {
	ask := func(s string) string {
		q, err := cleanQuestion(s)
		if err != nil {
			t.Fatal(err)
		}
		return q
	}
	linksample.Check(t, ask)
	linksample.CheckUnseen(t, ask)
}

// SECURITY: the same for what a tool answers.
func TestResult_SecretBesideOtherText(t *testing.T) {
	for name, policy := range map[string]aimask.Policy{"full": aimask.FullPolicy(), "real data": aimask.RealPolicy(false)} {
		t.Run(name, func(t *testing.T) {
			answer := func(s string) string {
				m, err := aimask.New(make([]byte, aimask.KeySize), policy)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := json.Marshal(map[string]any{"findings": []any{map[string]any{"title": s}}})
				if err != nil {
					t.Fatal(err)
				}
				p, err := prepareResult(Tool{Name: "list_findings", Class: aipolicy.ClassInternal}, string(raw), aipolicy.ClassInternal, m, newSeen())
				if err != nil {
					t.Fatal(err)
				}
				return p.text
			}
			linksample.Check(t, answer)
			linksample.CheckUnseen(t, answer)
		})
	}
}
