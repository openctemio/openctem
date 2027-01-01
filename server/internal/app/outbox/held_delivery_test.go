package outbox

import (
	"context"
	"testing"

	outboxdom "github.com/openctemio/openctem/server/pkg/domain/outbox"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// A send refused because outbound connections are on hold is not a try: the
// event is still there when the hold ends, however long it lasted.
func TestProcess_HeldSendIsNotATry(t *testing.T) {
	tenant := shared.NewID()
	h := newHarness(channel(tenant, "a"))
	urlA := "https://a.example.com/hook"
	h.fail[urlA] = true
	h.failWith = "send request failed: " + httpsec.ErrRouteHeld.Error()

	entry := outboxdom.NewOutbox(outboxdom.OutboxParams{TenantID: tenant, EventType: "new_finding", Title: "t", Severity: outboxdom.SeverityHigh})
	for range outboxdom.MaxDeliveryAttempts() + 3 {
		if err := h.svc.processOutboxEntry(context.Background(), entry, nil); err != nil {
			t.Fatal(err)
		}
		makeDue(entry)
	}
	d := entry.Deliveries()[0]
	if d.Attempts != 0 || d.Status != outboxdom.DeliveryPending || d.LastError == "" || h.outbox.deletes != 0 {
		t.Fatalf("delivery %+v, deletes %d", d, h.outbox.deletes)
	}
	h.fail[urlA] = false
	if err := h.svc.processOutboxEntry(context.Background(), entry, nil); err != nil {
		t.Fatal(err)
	}
	if len(h.events.events) != 1 || h.events.events[0].Status() != outboxdom.EventStatusCompleted {
		t.Fatalf("not delivered after the hold: %+v", entry.Deliveries())
	}
}
