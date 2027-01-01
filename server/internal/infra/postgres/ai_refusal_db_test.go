package postgres_test

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/adminnotice"
	"github.com/openctemio/openctem/server/internal/app/aiconnection"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type refusalMail struct {
	sent []string
	err  error
}

func (m *refusalMail) DeliverAdmins(_ context.Context, subject, body string) error {
	if m.err != nil {
		return m.err
	}
	m.sent = append(m.sent, subject+"\n"+body)
	return nil
}

type refusalBell struct {
	sent []notificationdom.NotificationParams
}

func (b *refusalBell) Notify(_ context.Context, p notificationdom.NotificationParams) error {
	b.sent = append(b.sent, p)
	return nil
}

type refusalAdmins struct{}

func (refusalAdmins) ActiveAdminIDs(_ context.Context, tenantID shared.ID) ([]shared.ID, error) {
	return []shared.ID{tenantID}, nil
}

// One notice when a connection starts to refuse and one when it answers again.
func TestAIConnectionRefusalNotices_DB(t *testing.T) {
	ctx := context.Background()
	db := testdb.PrivateDatabase(t, "ai_refusal", "../../../migrations")
	org := func(name string) shared.ID {
		id := shared.NewID()
		if _, err := db.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1::uuid, $2, $1::uuid::text)`, id.String(), name); err != nil {
			t.Fatal(err)
		}
		return id
	}
	mine, other := org("Northwind Secret Org"), org("Quiet Org")
	mail, bell := &refusalMail{}, &refusalBell{}
	watch := aiconnection.NewWatch(postgres.NewAIRefusals(&postgres.DB{DB: db}), refusalAdmins{}, bell,
		func() adminnotice.Deliverer { return mail }, logger.NewNop())

	own := llm.Outcome{Connection: "byok:" + mine.String(), TenantID: mine.String()}
	platform := llm.Outcome{Connection: "platform"}
	observe := func(o llm.Outcome, r llm.Refusal) {
		o.Refusal = r
		watch.Observe(ctx, o)
	}
	want := func(bells, mails int) {
		t.Helper()
		if len(bell.sent) != bells || len(mail.sent) != mails {
			t.Fatalf("%d notices in the app and %d to the platform, want %d and %d", len(bell.sent), len(mail.sent), bells, mails)
		}
	}

	// An answer of a connection that was never refused says nothing.
	observe(own, llm.RefusalNone)
	want(0, 0)

	// An organization's own connection: twice refused, told once, to it alone.
	observe(own, llm.RefusalCredit)
	observe(own, llm.RefusalCredit)
	want(1, 0)
	first := bell.sent[0]
	if first.TenantID != mine || first.TenantID == other || *first.AudienceID != mine || first.Message.Code != "ai.refusing_credit" {
		t.Fatalf("notice %+v", first)
	}

	// The platform's: its administrators only, and no organization named. A
	// notice that reached nobody is tried again at the next refused call.
	mail.err = adminnotice.ErrNoChannel
	observe(platform, llm.RefusalCredit)
	want(1, 0)
	mail.err = nil
	observe(platform, llm.RefusalCredit)
	observe(platform, llm.RefusalKey) // the same outage
	want(1, 1)
	if strings.Contains(mail.sent[0], "Northwind") || strings.Contains(mail.sent[0], mine.String()) {
		t.Fatalf("the platform notice names an organization: %s", mail.sent[0])
	}

	// One end each.
	observe(own, llm.RefusalNone)
	observe(own, llm.RefusalNone)
	observe(platform, llm.RefusalNone)
	observe(platform, llm.RefusalNone)
	want(2, 2)
	if bell.sent[1].Message.Code != "ai.answers_again" {
		t.Fatalf("end notice %+v", bell.sent[1])
	}

	// A refusal nobody called into for a week is over: the next one is told.
	age := func(by string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, `UPDATE ai_connection_refusals SET last_at = last_at - $1::interval, noticed_at = noticed_at - $1::interval`, by); err != nil {
			t.Fatal(err)
		}
	}

	// A provider that flaps: no second refusal notice within a day, and so no
	// second end. A refusal that is still there after a day is told.
	for range 3 {
		observe(own, llm.RefusalCredit)
		observe(own, llm.RefusalNone)
	}
	observe(own, llm.RefusalCredit)
	want(2, 2)
	age("25 hours")
	observe(own, llm.RefusalCredit)
	want(3, 2)
	observe(own, llm.RefusalNone)
	want(4, 2)

	// A refusal nobody called into for a week is over: the next one is told.
	age("25 hours")
	observe(own, llm.RefusalCredit)
	want(5, 2)
	age("8 days")
	observe(own, llm.RefusalKey)
	want(6, 2)
	observe(own, llm.RefusalNone)
	want(7, 2)

	// A missing model: another model's answer does not end it, so alternating
	// the two says nothing more.
	age("25 hours")
	missing := llm.Outcome{Connection: own.Connection, Model: "model-a", TenantID: own.TenantID}
	working := llm.Outcome{Connection: own.Connection, Model: "model-b", TenantID: own.TenantID}
	for range 3 {
		observe(missing, llm.RefusalModel)
		observe(working, llm.RefusalNone)
		age("25 hours")
	}
	want(8, 2)
	observe(missing, llm.RefusalNone)
	want(9, 2)

	// The platform's ordinary and internal connections do not clear each other.
	age("25 hours")
	internal := llm.Outcome{Connection: "platform-internal"}
	observe(platform, llm.RefusalCredit)
	want(9, 3)
	observe(internal, llm.RefusalNone)
	want(9, 3)
	observe(platform, llm.RefusalNone)
	want(9, 4)
}
