package assistant

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/safetext/linksample"
)

// SECURITY: a link beside, around or inside a secret never leaves it readable.
func TestQuestion_LinkBesideASecret(t *testing.T) {
	linksample.Check(t, func(s string) string {
		q, err := cleanQuestion(s)
		if err != nil {
			t.Fatal(err)
		}
		return q
	})
}
