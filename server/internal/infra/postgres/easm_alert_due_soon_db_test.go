package postgres

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A week before the date, an expiring domain or certificate is announced a
// second time (docs/specs/easm-expiry-second-alert.md). Requires DATABASE_URL.
func TestEASMAlerts_DueSoon(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	db := &DB{DB: sqlDB}
	alerts := NewEASMAlerter(db)
	writer := NewEASMExposureWriter(db, alerts)
	scans := NewAnnouncingExposureRepository(db, alerts)
	dns := NewEASMDNSRepository(db)

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := sqlDB.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	asset := func(tn shared.ID, name string) shared.ID {
		id := seedNamedAsset(ctx, t, dns, tn, name, "domain", "active")
		exec(`INSERT INTO asset_attributions (asset_id, tenant_id, state, confidence) VALUES ($1, $2, 'confirmed', 90)`, id.String(), tn.String())
		return id
	}
	event := func(tn, assetID shared.ID, typ exposure.EventType, sev exposure.Severity) *exposure.ExposureEvent {
		t.Helper()
		ev, err := exposure.NewExposureEvent(tn, typ, sev, "due.example.com expires on 2027-03-08", "cert_transparency", map[string]any{"domain": "due.example.com"})
		if err != nil {
			t.Fatal(err)
		}
		ev.SetAssetID(&assetID)
		return ev
	}
	reasons := func(tn shared.ID) string {
		t.Helper()
		var out string
		if err := sqlDB.QueryRowContext(ctx, `SELECT COALESCE(string_agg(metadata->>'reason', ' ' ORDER BY created_at, id), '') FROM notification_outbox
			WHERE tenant_id = $1 AND aggregate_type = 'exposure'`, tn.String()).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	// The two ways an exposure is seen again: the monitors' bulk upsert, and
	// the scans' read, change, update.
	paths := map[string]func(*testing.T, *exposure.ExposureEvent){
		"monitor": func(t *testing.T, ev *exposure.ExposureEvent) {
			if err := writer.BulkUpsert(ctx, []*exposure.ExposureEvent{ev}); err != nil {
				t.Fatal(err)
			}
		},
		"scan": func(t *testing.T, ev *exposure.ExposureEvent) {
			stored, err := scans.GetByFingerprint(ctx, ev.TenantID(), ev.Fingerprint())
			if exposure.IsExposureEventNotFound(err) {
				if err := scans.Create(ctx, ev); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !stored.HasSeverityOverride() {
				if err := stored.UpdateSeverity(ev.Severity()); err != nil {
					t.Fatal(err)
				}
			}
			stored.MarkSeen()
			if err := scans.Update(ctx, stored); err != nil {
				t.Fatal(err)
			}
		},
	}
	const medium, high = exposure.SeverityMedium, exposure.SeverityHigh
	for path, see := range paths {
		steps := func(typ exposure.EventType, between string, sevs ...exposure.Severity) (string, shared.ID) {
			t.Helper()
			tn := seedTestTenant(ctx, t, sqlDB)
			id := asset(tn, "due.example.com")
			for i, s := range sevs {
				see(t, event(tn, id, typ, s))
				if i == 0 && between != "" {
					exec(strings.ReplaceAll(between, "$T", "'"+tn.String()+"'"))
				}
			}
			return reasons(tn), tn
		}
		for _, c := range []struct {
			name    string
			typ     exposure.EventType
			between string
			sevs    []exposure.Severity
			want    string
		}{
			{"domain", exposure.EventTypeDomainExpiring, "", []exposure.Severity{medium, medium, high, high}, "new due_soon"},
			{"certificate", exposure.EventTypeCertificateExpiring, "", []exposure.Severity{medium, high, high}, "new due_soon"},
			{"certificate, low before", exposure.EventTypeCertificateExpiring, "", []exposure.Severity{exposure.SeverityLow, high}, "due_soon"},
			{"high from the start", exposure.EventTypeDomainExpiring, "", []exposure.Severity{high, medium, high}, "new"},
			{"back to medium and high again", exposure.EventTypeDomainExpiring, "", []exposure.Severity{medium, high, medium, high}, "new due_soon"},
			{"in progress", exposure.EventTypeDomainExpiring, `UPDATE exposure_events SET state = 'in_progress' WHERE tenant_id = $T`, []exposure.Severity{medium, high}, "new due_soon"},
			{"accepted", exposure.EventTypeDomainExpiring, `UPDATE exposure_events SET state = 'accepted' WHERE tenant_id = $T`, []exposure.Severity{medium, high}, "new"},
			{"a person's severity", exposure.EventTypeDomainExpiring, `UPDATE exposure_events SET severity = 'low', source_severity = 'medium', severity_overridden_at = now(), severity_override_reason = 'planned' WHERE tenant_id = $T`, []exposure.Severity{medium, high}, "new"},
			{"rejected asset", exposure.EventTypeDomainExpiring, `UPDATE asset_attributions SET state = 'rejected' WHERE tenant_id = $T`, []exposure.Severity{medium, high}, "new"},
			{"another type", exposure.EventTypeSSLIssue, "", []exposure.Severity{medium, high}, "new"},
			// The same exposure serves next year's certificate of the host.
			{"announced last year", exposure.EventTypeCertificateExpiring, `UPDATE exposure_events SET first_seen_at = now() - interval '1 year', peak_severity = 'high' WHERE tenant_id = $T`, []exposure.Severity{medium, high, high}, "new due_soon"},
		} {
			t.Run(path+"/"+c.name, func(t *testing.T) {
				got, tn := steps(c.typ, c.between, c.sevs...)
				if got != c.want {
					t.Fatalf("alerts %q, want %q", got, c.want)
				}
				var history int
				if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM exposure_state_history h JOIN exposure_events e ON e.id = h.exposure_event_id
					WHERE e.tenant_id = $1 AND h.reason = $2 AND h.previous_state = h.new_state AND h.changed_by IS NULL`, tn.String(), dueSoonNote).Scan(&history); err != nil {
					t.Fatal(err)
				}
				if want := strings.Count(got, "due_soon"); c.name != "rejected asset" && history != want {
					t.Fatalf("history entries %d, want %d", history, want)
				}
			})
		}
	}

	t.Run("the text says how much time is left, and nobody else gets it", func(t *testing.T) {
		tn, other := seedTestTenant(ctx, t, sqlDB), seedTestTenant(ctx, t, sqlDB)
		id, theirs := asset(tn, "due.example.com"), asset(other, "due.example.com")
		for _, s := range []exposure.Severity{medium, high} {
			paths["monitor"](t, event(tn, id, exposure.EventTypeDomainExpiring, s))
		}
		paths["monitor"](t, event(other, theirs, exposure.EventTypeDomainExpiring, medium))
		var title, body, sev string
		if err := sqlDB.QueryRowContext(ctx, `SELECT title, body, severity FROM notification_outbox
			WHERE tenant_id = $1 AND metadata->>'reason' = 'due_soon'`, tn.String()).Scan(&title, &body, &sev); err != nil {
			t.Fatal(err)
		}
		if title != "7 days or less left: due.example.com expires on 2027-03-08" || sev != "high" || !strings.HasPrefix(body, "Still open external exposure") {
			t.Fatalf("%q %q %q", title, body, sev)
		}
		if got := reasons(other); got != "new" {
			t.Fatalf("the other organization got %q", got)
		}
	})

	t.Run("two servers at once: one alert", func(t *testing.T) {
		tn := seedTestTenant(ctx, t, sqlDB)
		id := asset(tn, "due.example.com")
		paths["monitor"](t, event(tn, id, exposure.EventTypeDomainExpiring, medium))
		errs := make(chan error, 4)
		for range cap(errs) {
			ev := event(tn, id, exposure.EventTypeDomainExpiring, high)
			go func() { errs <- writer.BulkUpsert(ctx, []*exposure.ExposureEvent{ev}) }()
		}
		for range cap(errs) {
			if err := <-errs; err != nil {
				t.Error(err)
			}
		}
		if got := strings.Fields(reasons(tn)); !slices.Equal(got, []string{"new", "due_soon"}) {
			t.Fatalf("alerts %v", got)
		}
	})

	t.Run("a renewed domain is not announced", func(t *testing.T) {
		tn := seedTestTenant(ctx, t, sqlDB)
		ev := event(tn, asset(tn, "due.example.com"), exposure.EventTypeDomainExpiring, medium)
		paths["monitor"](t, ev)
		if n, err := dns.ResolveAuto(ctx, tn, "cert_transparency", []string{ev.Fingerprint()}, "renewed"); err != nil || n != 1 {
			t.Fatalf("resolve %d %v", n, err)
		}
		if got := reasons(tn); got != "new" {
			t.Fatalf("alerts %q", got)
		}
	})
}
