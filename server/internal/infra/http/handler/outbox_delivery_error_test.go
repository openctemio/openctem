package handler

import (
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/outbox"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// A waiting notification tells its error in the same words as the notification
// history; the full text is in the server log.
func TestOutboxEntryTellsDeliveryErrorsInFixedWords(t *testing.T) {
	answer := func(stored string) string {
		now := time.Now()
		return outboxToResponse(outbox.Reconstitute(outbox.NewID(), shared.NewID(), "new_finding", "finding", nil,
			"t", "", outbox.SeverityHigh, "", nil, outbox.OutboxStatusPending, 1, 3, stored,
			now, nil, "", now, now, nil)).LastError
	}
	unknown := answer("Mail: send email: smtp host rejected: " + httpsec.ErrUnresolvable.Error())
	refused := answer("Mail: send email: smtp host rejected: " + httpsec.ErrBlockedDestination.Error())
	if unknown == "" || unknown != refused {
		t.Errorf("an unknown name answers %q and a refused address %q, want one answer", unknown, refused)
	}
	if got := answer("Mail: send email: failed to connect: dial tcp 192.0.2.7:25: connect: connection refused"); strings.Contains(got, "192.0.2.7") {
		t.Errorf("the answer names an address: %q", got)
	}
	if got := answer("integration is not connected"); got != "integration is not connected" {
		t.Errorf("a plain reason changed to %q", got)
	}
	if got := answer(""); got != "" {
		t.Errorf("no error reads %q", got)
	}
}
