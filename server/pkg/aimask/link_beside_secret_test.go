package aimask_test

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/safetext/linksample"
)

// SECURITY: a link beside, around or inside a secret never leaves it readable.
func TestMask_LinkBesideASecret(t *testing.T) {
	for name, policy := range map[string]aimask.Policy{"full": aimask.FullPolicy(), "real data": aimask.RealPolicy(false), "secrets always masked": aimask.RealPolicy(true).SecretsMasked()} {
		t.Run(name, func(t *testing.T) {
			masker := func() *aimask.Masker {
				m, err := aimask.New(make([]byte, aimask.KeySize), policy)
				if err != nil {
					t.Fatal(err)
				}
				return m
			}
			linksample.Check(t, func(s string) string { return masker().MaskText(s) })
			linksample.Check(t, func(s string) string { return masker().MaskStrict(s) })
			linksample.Check(t, func(s string) string { return masker().MaskCode(s, "a.py") })
			linksample.Check(t, func(s string) string { return masker().MaskPackage(s) })
			// No secret is kept to be put back.
			linksample.Check(t, func(s string) string {
				m := masker()
				sent := m.MaskText(s)
				back, _ := m.Unmasker().Unmask(sent)
				return back
			})
		})
	}
	// A connection that gets the secrets: a model that repeats one is cut.
	linksample.Check(t, func(s string) string {
		m, err := aimask.New(make([]byte, aimask.KeySize), aimask.RealPolicy(true))
		if err != nil {
			t.Fatal(err)
		}
		sent := m.MaskText(s)
		back, _ := m.Unmasker().Unmask(sent)
		return back
	})
}
