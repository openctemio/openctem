package notifier

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/safetext/linksample"
)

// SECURITY: a link beside, around or inside a secret never leaves it readable.
func TestMessage_LinkBesideASecret(t *testing.T) {
	linksample.Check(t, func(s string) string { return Message{Body: s}.Cleaned().Body })
	linksample.Check(t, func(s string) string { return Message{Fields: map[string]string{"a": s}}.Cleaned().Fields["a"] })
}
