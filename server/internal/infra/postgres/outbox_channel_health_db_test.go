package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/outbox"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A channel whose sends fail is told apart from one that works, while the
// events are tried again and after they were given up on.
func TestUndeliveredByChannel(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo, events := NewOutboxRepository(&DB{DB: db}), NewOutboxEventRepository(&DB{DB: db})
	a, b := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	now := time.Now().UTC().Truncate(time.Second)
	const (
		broken   = "11111111-1111-1111-1111-111111111111"
		repaired = "22222222-2222-2222-2222-222222222222"
		moved    = "33333333-3333-3333-3333-333333333333"
	)
	entry := func(tenant shared.ID, archive bool, ds ...outbox.ChannelDelivery) {
		t.Helper()
		e := outbox.NewOutbox(outbox.OutboxParams{TenantID: tenant, EventType: "new_finding", Title: "t", Severity: outbox.SeverityHigh})
		if err := repo.Create(ctx, e); err != nil {
			t.Fatal(err)
		}
		e.SetDeliveries(ds)
		e.SettleDeliveries(now)
		if !archive {
			if err := repo.Update(ctx, e); err != nil {
				t.Fatal(err)
			}
			return
		}
		ok, failed, res := e.DeliveryResults()
		if err := events.Create(ctx, outbox.NewEventFromOutbox(e, outbox.ProcessingResults{IntegrationsSucceeded: ok, IntegrationsFailed: failed, SendResults: res})); err != nil {
			t.Fatal(err)
		}
		if err := repo.Delete(ctx, e.ID()); err != nil {
			t.Fatal(err)
		}
	}
	failedAt := func(id string, at time.Time, msg string) outbox.ChannelDelivery {
		d := outbox.NewChannelDelivery(id, "c", "slack")
		d.RecordFailure(at, msg)
		return d
	}
	dead := failedAt(broken, now.Add(-2*time.Hour), "first")
	dead.Status, dead.NextAttemptAt = outbox.DeliveryDead, nil
	entry(a, true, dead)
	entry(a, false, failedAt(broken, now.Add(-time.Hour), "status 404"))
	entry(a, false, failedAt(repaired, now.Add(-time.Hour), "status 500"))
	fine := outbox.NewChannelDelivery(repaired, "c", "slack")
	fine.RecordSuccess(now, "m")
	entry(a, true, fine)
	gone := outbox.NewChannelDelivery(moved, "c", "slack")
	gone.Abandon(now, outbox.AbandonedReason)
	entry(a, true, gone)

	// Failed, worked, failed again: only what came after the last success.
	const again = "44444444-4444-4444-4444-444444444444"
	for i, msg := range []string{"old", "", "status 503", "status 504"} {
		at := now.Add(time.Duration(i-4) * time.Hour)
		d := failedAt(again, at, msg)
		d.Status, d.NextAttemptAt = outbox.DeliveryDead, nil
		if msg == "" {
			d = outbox.NewChannelDelivery(again, "c", "slack")
			d.RecordSuccess(at, "m")
		}
		entry(a, true, d)
	}

	got, err := repo.UndeliveredByChannel(ctx, a, now.Add(-outbox.UndeliveredWindow))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[again].Count != 2 || got[again].LastError != "status 504" || !got[again].LastAt.Equal(now.Add(-time.Hour)) {
		t.Errorf("undelivered = %+v, want 2 after the last success on the channel that failed again", got)
	}
	if got[broken].Count != 2 || got[broken].LastError != "status 404" || !got[broken].LastAt.Equal(now.Add(-time.Hour)) {
		t.Errorf("undelivered = %+v, want 2 on the broken channel", got)
	}
	if other, err := repo.UndeliveredByChannel(ctx, b, now.Add(-outbox.UndeliveredWindow)); err != nil || len(other) != 0 {
		t.Errorf("another organization reads %+v (%v)", other, err)
	}
	// The queue says how many of the waiting entries already failed.
	st, err := repo.GetStats(ctx, &a)
	if err != nil || st.Pending != 2 || st.Retrying != 2 {
		t.Errorf("stats = %+v (%v), want 2 pending, 2 retrying", st, err)
	}
}
