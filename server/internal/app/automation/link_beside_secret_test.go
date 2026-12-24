package automation

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/safetext/linksample"
)

// SECURITY: a link beside, around or inside a secret never leaves it readable.
func TestNotification_LinkBesideASecret(t *testing.T) {
	h := &DefaultNotificationHandler{}
	linksample.Check(t, func(s string) string { return h.resolveString(map[string]any{"body": s}, "body", &NotificationInput{}) })
}
