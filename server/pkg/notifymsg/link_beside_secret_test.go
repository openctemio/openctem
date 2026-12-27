package notifymsg

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/safetext/linksample"
)

// SECURITY: a link beside, around or inside a secret never leaves it readable.
func TestNotice_LinkBesideASecret(t *testing.T) {
	linksample.Check(t, func(s string) string { return maskCut(s, 1000) })
}
