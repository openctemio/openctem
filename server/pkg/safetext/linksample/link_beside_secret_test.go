package linksample

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/safetext"
)

// SECURITY: a link beside, around or inside a secret never leaves it readable.
func TestRedactSecrets_LinkBesideASecret(t *testing.T) {
	Check(t, safetext.RedactSecrets)
}
