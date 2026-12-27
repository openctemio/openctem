package postgres

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/easm"
	"github.com/openctemio/openctem/server/internal/app/outbox"
	"github.com/openctemio/openctem/server/pkg/domain/easmchange"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

type weeklyDigestDefaults struct{}

func (weeklyDigestDefaults) GetEASMSettings(context.Context, string) (*tenant.EASMSettings, error) {
	return &tenant.EASMSettings{}, nil
}

// weeklyDigestSink keeps what one digest run sends to the channels and to the
// administrators.
type weeklyDigestSink struct {
	channel []outbox.EnqueueParams
	inApp   []notificationdom.NotificationParams
}

func (s *weeklyDigestSink) Enqueue(_ context.Context, p outbox.EnqueueParams) error {
	s.channel = append(s.channel, p)
	return nil
}

func (s *weeklyDigestSink) Notify(_ context.Context, p notificationdom.NotificationParams) error {
	s.inApp = append(s.inApp, p)
	return nil
}

// The weekly digest covers the inventory without the assets only private
// programs list, in its names and in its counts, for channels and for
// administrators. Requires DATABASE_URL.
func TestWeeklyDigestAssets_DB(t *testing.T) {
	now := time.Now().UTC()
	slot, _ := easmchange.DigestSlot(now, easmchange.Weekday(0))
	appeared := func(fx privateProgramFixture, tenantID, assetID shared.ID) {
		t.Helper()
		mustExec(t, fx.db, `INSERT INTO asset_state_history (tenant_id, asset_id, change_type, source, changed_at) VALUES ($1, $2, 'appeared', 'scan', $3)`,
			tenantID.String(), assetID.String(), slot.Add(-24*time.Hour))
	}
	exposed := func(fx privateProgramFixture, assetID shared.ID) {
		t.Helper()
		mustExec(t, fx.db, `INSERT INTO exposure_events (tenant_id, asset_id, event_type, severity, state, title, fingerprint, source, first_seen_at)
			VALUES ($1, $2, 'dangling_cname', 'high', 'active', 'title', $3, 'easm_dns', $4)`,
			fx.tenant.String(), assetID.String(), shared.NewID().String(), slot.Add(-24*time.Hour))
	}
	run := func(fx privateProgramFixture, tenantID shared.ID) (bool, *weeklyDigestSink) {
		t.Helper()
		sink := &weeklyDigestSink{}
		job := easm.NewDigestJob(NewEASMChangeRepository(fx.pdb), weeklyDigestDefaults{}, sink, sink, NewMemberLifecycleRepository(fx.pdb), nil)
		job.SetClock(func() time.Time { return now })
		sent, err := job.RunTenant(context.Background(), tenantID)
		if err != nil {
			t.Fatal(err)
		}
		return sent, sink
	}

	t.Run("a program's asset is not named and not counted", func(t *testing.T) {
		fx := seedPrivateProgram(t)
		for _, id := range []shared.ID{fx.hidden, fx.shared1, fx.own} {
			appeared(fx, fx.tenant, id)
		}
		exposed(fx, fx.hidden)
		appeared(fx, fx.other, fx.foreign)

		sent, sink := run(fx, fx.tenant)
		if !sent || len(sink.channel) != 1 || len(sink.inApp) != 2 {
			t.Fatalf("sent %v, %d channel messages, %d notices; want one message and a notice to the owner and the administrator",
				sent, len(sink.channel), len(sink.inApp))
		}
		msg := sink.channel[0]
		texts := map[string]string{"channel": msg.Title + "\n" + msg.Body + "\n" + fmt.Sprint(msg.Metadata)}
		for i, n := range sink.inApp {
			texts[fmt.Sprintf("notice %d", i)] = n.Title + "\n" + n.Body
			if n.Message.Params["count"] != 2 {
				t.Errorf("notice %d counts %v changes, want 2", i, n.Message.Params["count"])
			}
			if strings.Contains(fmt.Sprint(n.Message.Params), "app.p"+fx.suffix) {
				t.Errorf("notice %d names the program's asset in its message", i)
			}
		}
		for where, text := range texts {
			if strings.Contains(text, "app.p"+fx.suffix) || strings.Contains(text, "1 dangling") || strings.Contains(text, "dns_dangling:1") {
				t.Errorf("%s tells of the program's asset: %s", where, text)
			}
			// An asset the organization had before the program is its own.
			for _, name := range []string{"shop.p" + fx.suffix + ".example", "www.own" + fx.suffix + ".example"} {
				if !strings.Contains(text, name) {
					t.Errorf("%s misses %s: %s", where, name, text)
				}
			}
			if !strings.Contains(text, "2 changes") || !strings.Contains(text, "2 new hosts") {
				t.Errorf("%s: wrong counts: %s", where, text)
			}
		}
		if msg.Metadata["total"] != 2 {
			t.Errorf("metadata total %v, want 2", msg.Metadata["total"])
		}

		// Another organization, without a private program, has an asset of the
		// same name: its digest is what it always was.
		sent, sink = run(fx, fx.other)
		if !sent || len(sink.channel) != 1 {
			t.Fatalf("the other organization: sent %v, %d messages", sent, len(sink.channel))
		}
		if got, want := sink.channel[0].Title, "Attack surface: 1 change in the week to "+notifymsg.Date(slot); got != want {
			t.Errorf("title %q, want %q", got, want)
		}
		if got, want := sink.channel[0].Body, "1 new host.\n- new host: app.p"+fx.suffix+".example"; got != want {
			t.Errorf("body %q, want %q", got, want)
		}
	})

	t.Run("only a program's assets changed: no digest", func(t *testing.T) {
		for _, optIn := range []bool{false, true} {
			fx := seedPrivateProgram(t)
			mustExec(t, fx.db, `UPDATE bounty_programs SET org_channels_opt_in = $2 WHERE tenant_id = $1`, fx.tenant.String(), optIn)
			appeared(fx, fx.tenant, fx.hidden)
			exposed(fx, fx.hidden)
			if sent, sink := run(fx, fx.tenant); sent || len(sink.channel)+len(sink.inApp) != 0 {
				t.Errorf("organization channels allowed %v: sent %v, %d channel messages, %d notices", optIn, sent, len(sink.channel), len(sink.inApp))
			}
		}
	})
}
