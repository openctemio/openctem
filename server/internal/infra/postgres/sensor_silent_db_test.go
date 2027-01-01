package postgres_test

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/systemstatus"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type silentMail struct{ sent []string }

func (m *silentMail) DeliverAdmins(_ context.Context, subject, body string) error {
	m.sent = append(m.sent, subject+"\n"+body)
	return nil
}

type silentBell struct {
	sent []notificationdom.NotificationParams
}

func (b *silentBell) Notify(_ context.Context, p notificationdom.NotificationParams) error {
	b.sent = append(b.sent, p)
	return nil
}

// oneAdmin gives every organization one administrator, its own id.
type oneAdmin struct{}

func (oneAdmin) ActiveAdminIDs(_ context.Context, tenantID shared.ID) ([]shared.ID, error) {
	return []shared.ID{tenantID}, nil
}

// docs/specs/silent-sensor-notices.md, R3 to R6.
func TestSensorOfflineInAppOncePerOutage_DB(t *testing.T) {
	ctx := context.Background()
	db := testdb.PrivateDatabase(t, "sensor_silent", "../../../migrations")
	org := func(name string) shared.ID {
		id := shared.NewID()
		silenceExec(t, db, `INSERT INTO tenants (id, name, slug) VALUES ($1::uuid, $2, $1::uuid::text)`, id.String(), name)
		return id
	}
	mine, quiet := org("Northwind Secret Org"), org("Quiet Org")

	sensor := func(tenant shared.ID, name, status, health, mode string, silentFor time.Duration) shared.ID {
		id := shared.NewID()
		silenceExec(t, db, `INSERT INTO sensors (id, tenant_id, name, type, status, health, api_key_hash, api_key_prefix,
				execution_mode, max_concurrent_jobs, last_seen_at)
			VALUES ($1::uuid, $2, $3, 'sensor', $4, $5, $1::uuid::text, 'p', $6, 5, NOW() - make_interval(secs => $7))`,
			id.String(), tenant.String(), name, status, health, mode, silentFor.Seconds())
		return id
	}
	const weeks = 21 * 24 * time.Hour
	gone := sensor(mine, "gone-one", "active", "offline", "daemon", weeks)
	sensor(mine, "online-one", "active", "online", "daemon", time.Minute)
	sensor(mine, "just-offline", "active", "offline", "daemon", time.Hour)
	sensor(mine, "retired", "revoked", "offline", "daemon", weeks)
	sensor(mine, "paused", "disabled", "offline", "daemon", weeks)
	sensor(mine, "ci-runner", "active", "offline", "standalone", weeks)
	sensor(quiet, "healthy", "active", "online", "daemon", time.Minute)

	// Checks the coverage planner holds for want of a sensor, and one of the
	// other organization that must stay with it.
	paused := func(tenant shared.ID, capability, reason string) {
		silenceExec(t, db, `INSERT INTO asset_coverage_alerts (tenant_id, capability, kind, reason, active)
			VALUES ($1, $2, 'readiness', $3, true)`, tenant.String(), capability, reason)
	}
	paused(mine, "probe.http", "sensor_offline")
	paused(mine, "dns.email", "no_scope")
	paused(quiet, "lookup.asn", "sensor_offline")

	repo := postgres.NewSensorRepository(&postgres.DB{DB: db})
	pending := func(tenant shared.ID, want bool) {
		t.Helper()
		got, err := repo.SensorNoticePending(ctx, tenant)
		if err != nil || got != want {
			t.Fatalf("notice pending = %v (%v), want %v", got, err, want)
		}
	}
	pending(mine, true)
	pending(quiet, false)

	mail, bell := &silentMail{}, &silentBell{}
	w := systemstatus.NewWatcher(systemstatus.New(systemstatus.Config{}, systemstatus.Deps{}), mail, nil, time.Minute, logger.NewNop())
	w.SetSilentSensors(repo, oneAdmin{}, bell)
	pass := func() {
		t.Helper()
		if _, err := w.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
	}

	// The first pass, as at an upgrade: one notice for the one gone sensor,
	// and a second pass says nothing more.
	pass()
	pass()
	if len(bell.sent) != 1 || bell.sent[0].TenantID != mine {
		t.Fatalf("notices = %+v, want one to the organization with the gone sensor", bell.sent)
	}
	if n := bell.sent[0]; !strings.Contains(n.Body, "gone-one") || strings.Contains(n.Body, "retired") ||
		strings.Contains(n.Body, "paused") || strings.Contains(n.Body, "just-offline") || strings.Contains(n.Body, "ci-runner") {
		t.Fatalf("notice names the wrong sensors: %q", n.Body)
	}
	if n := bell.sent[0]; n.Message.Code != "sensor.silent_paused" || !strings.Contains(n.Body, "Paused checks: ") ||
		strings.Count(n.Body, "Paused checks") != 1 || n.Message.Params["checks"] == nil {
		t.Fatalf("notice does not name the paused check: %+v", n)
	}
	if checks := bell.sent[0].Message.Params["checks"].([]*notificationdom.Message); len(checks) != 1 ||
		checks[0].Params["capability"] != "probe.http" {
		t.Fatalf("paused checks = %+v, want probe.http only", checks)
	}
	// just-offline is still to be told; the weeks-gone one was told.
	pending(mine, true)
	pending(quiet, false)
	if len(mail.sent) != 1 || !strings.Contains(mail.sent[0], "1 sensor has") {
		t.Fatalf("administrator messages = %q, want one counting one sensor", mail.sent)
	}
	for _, secret := range []string{"Northwind", "gone-one", mine.String()} {
		if strings.Contains(mail.sent[0], secret) {
			t.Fatalf("the platform message carries %q: %q", secret, mail.sent[0])
		}
	}

	// Several sensors that went silent together give one notice.
	for _, name := range []string{"a", "b", "c", "d"} {
		sensor(quiet, name, "active", "offline", "daemon", weeks)
	}
	bell.sent, mail.sent = nil, nil
	pass()
	if len(bell.sent) != 1 || bell.sent[0].TenantID != quiet || bell.sent[0].Message.Code != "sensor.silent_more_paused" {
		t.Fatalf("notices = %+v, want one for four sensors", bell.sent)
	}

	// Heard again: one notice and one message, then nothing.
	silenceExec(t, db, `UPDATE sensors SET health = 'online', last_seen_at = NOW() + interval '1 second' WHERE id = $1`, gone.String())
	bell.sent, mail.sent = nil, nil
	pass()
	pass()
	if len(bell.sent) != 1 || bell.sent[0].TenantID != mine || bell.sent[0].Message.Code != "sensor.heard_again" {
		t.Fatalf("notices = %+v, want one that the sensor is back", bell.sent)
	}
	if len(mail.sent) != 1 || !strings.HasPrefix(mail.sent[0], "[OK]") {
		t.Fatalf("administrator messages = %q, want one recovery", mail.sent)
	}

	// A second outage of the same sensor is a new one.
	silenceExec(t, db, `UPDATE sensors SET health = 'offline', last_seen_at = NOW() - interval '2 days' WHERE id = $1`, gone.String())
	bell.sent, mail.sent = nil, nil
	pass()
	pass()
	if len(bell.sent) != 1 || bell.sent[0].TenantID != mine {
		t.Fatalf("notices = %+v, want one for the new outage", bell.sent)
	}

	// Retiring a silent sensor drops it without a notice.
	silenceExec(t, db, `UPDATE sensors SET status = 'revoked' WHERE tenant_id = $1 OR id = $2`, quiet.String(), gone.String())
	bell.sent, mail.sent = nil, nil
	pass()
	if len(bell.sent) != 0 || len(mail.sent) != 0 {
		t.Fatalf("retiring told: notices %+v, messages %q", bell.sent, mail.sent)
	}
}

func silenceExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(), query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}
