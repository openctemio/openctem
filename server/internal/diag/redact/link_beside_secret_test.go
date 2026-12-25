package redact

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/safetext/linksample"
)

// SECURITY: a link beside, around or inside a secret never leaves it readable.
func TestSupportBundle_LinkBesideASecret(t *testing.T) {
	r := NewWithKey(make([]byte, 32))
	linksample.Check(t, r.Text)
	linksample.Check(t, r.Code)
}
