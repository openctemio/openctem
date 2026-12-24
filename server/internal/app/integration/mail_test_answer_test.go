package integration

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// The test of a mail channel and its history use the same fixed words; the full
// text is in the server log.
func TestMailChannelAnswersDoNotTellHostsApart(t *testing.T) {
	const prefix = "send email: smtp host rejected: "
	unknown, refused := prefix+httpsec.ErrUnresolvable.Error(), prefix+httpsec.ErrBlockedDestination.Error()
	if a, b := ClassifySendFailure(unknown), ClassifySendFailure(refused); a != b || a.Code == "" {
		t.Errorf("test of the channel: %+v and %+v, want one answer", a, b)
	}
	if a, b := PublicDeliveryError(unknown), PublicDeliveryError(refused); a != b || a == unknown {
		t.Errorf("history: %q and %q, want one answer", a, b)
	}
}
