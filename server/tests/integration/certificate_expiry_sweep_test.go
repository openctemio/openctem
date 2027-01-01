package integration

import (
	"database/sql"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/certmonitor"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The daily step over stored certificate expiries: a date that passed is no
// longer "expiring soon", and a newer certificate closes the old exposure.

type expiryRig struct {
	db     *sql.DB
	events *postgres.ExposureRepository
	sweep  *certmonitor.ExpirySweep
}

func newExpiryRig(t *testing.T) expiryRig {
	t.Helper()
	db := setupTestDB(t)
	t.Cleanup(func() { _ = db.Close() })
	pg := &postgres.DB{DB: db}
	events := postgres.NewExposureRepository(pg)
	return expiryRig{db: db, events: events, sweep: certmonitor.NewExpirySweep(events, events,
		postgres.NewExposureStateHistoryRepository(pg), events, postgres.NewEASMDNSRepository(pg))}
}

// expiring stores one open certificate_expiring exposure of the host ending at
// notAfter, as the Certificate Transparency sweep writes it.
func (r expiryRig) expiring(t *testing.T, tenant shared.ID, host string, notAfter time.Time) {
	t.Helper()
	ev, err := exposure.NewExposureEvent(tenant, exposure.EventTypeCertificateExpiring, exposure.SeverityHigh,
		"TLS certificate expiring soon: "+host, certmonitor.Source,
		map[string]any{"domain": host, "not_after": notAfter.UTC().Format(time.RFC3339)})
	if err != nil {
		t.Fatal(err)
	}
	ev.UseFingerprint(exposure.Fingerprint(tenant.String(), ev.EventType().String(), ev.Title(), certmonitor.Source, "",
		map[string]any{"domain": host}))
	if err := r.events.Upsert(t.Context(), ev); err != nil {
		t.Fatal(err)
	}
}

func (r expiryRig) states(t *testing.T, tenant shared.ID) map[string]string {
	t.Helper()
	rows, err := r.db.QueryContext(t.Context(), `SELECT event_type || ' ' || (details->>'domain'), state FROM exposure_events WHERE tenant_id = $1`, tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			t.Fatal(err)
		}
		out[k] = v
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func (r expiryRig) run(t *testing.T) {
	t.Helper()
	if _, err := r.sweep.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func wantStates(t *testing.T, got, want map[string]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("exposures %v, want %v", got, want)
		return
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, want %q (all: %v)", k, got[k], v, got)
		}
	}
}

func TestExpiringPastDateBecomesExpired_DB(t *testing.T) {
	r := newExpiryRig(t)
	tenant := createTestTenant(t, r.db, "cert-past")
	other := createTestTenant(t, r.db, "cert-future")
	r.expiring(t, tenant, "old.example.com", time.Now().Add(-48*time.Hour))
	r.expiring(t, other, "soon.example.com", time.Now().Add(48*time.Hour))

	for range 2 { // safe to run again
		r.run(t)
		wantStates(t, r.states(t, tenant), map[string]string{
			"certificate_expiring old.example.com": "resolved",
			"certificate_expired old.example.com":  "active",
		})
		wantStates(t, r.states(t, other), map[string]string{"certificate_expiring soon.example.com": "active"})
	}
}

func TestExpiringResolvedByNewerCertificate_DB(t *testing.T) {
	r := newExpiryRig(t)
	tenant := createTestTenant(t, r.db, "cert-renewed")
	other := createTestTenant(t, r.db, "cert-not-renewed")
	for _, tn := range []shared.ID{tenant, other} {
		r.expiring(t, tn, "www.example.com", time.Now().Add(-48*time.Hour))
	}
	// Only the first organization's logs show the newer certificate.
	asset := shared.NewID()
	if _, err := r.db.ExecContext(t.Context(), `INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'www.example.com', 'subdomain')`,
		asset.String(), tenant.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), `INSERT INTO easm_evidence (id, tenant_id, asset_id, rule, technique, source, weight, observed)
		VALUES ($1, $2, $3, 'verified_root', 'cert_transparency', 'crtsh', 1, jsonb_build_object('not_after', $4::text))`,
		shared.NewID().String(), tenant.String(), asset.String(), time.Now().Add(60*24*time.Hour).UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}

	r.run(t)
	wantStates(t, r.states(t, tenant), map[string]string{"certificate_expiring www.example.com": "resolved"})
	wantStates(t, r.states(t, other), map[string]string{
		"certificate_expiring www.example.com": "resolved",
		"certificate_expired www.example.com":  "active",
	})
}

// An asset that is out of scope is not the organization's to hear about: its
// certificate exposure is left as it is, and no "expired" one is raised.
func TestExpiringOfOutOfScopeAssetIsLeftAlone_DB(t *testing.T) {
	r := newExpiryRig(t)
	tenant := createTestTenant(t, r.db, "cert-scope")
	other := createTestTenant(t, r.db, "cert-scope-other")
	past := time.Now().Add(-48 * time.Hour)
	for _, c := range []struct {
		tenant shared.ID
		host   string
		hidden bool
	}{{tenant, "gone.example.com", true}, {tenant, "kept.example.com", false}, {other, "gone.example.com", false}} {
		r.expiring(t, c.tenant, c.host, past)
		asset := shared.NewID()
		if _, err := r.db.ExecContext(t.Context(), `INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'subdomain')`,
			asset.String(), c.tenant.String(), c.host); err != nil {
			t.Fatal(err)
		}
		if c.hidden {
			if _, err := r.db.ExecContext(t.Context(), `UPDATE assets SET out_of_scope_kind = 'not_ours', out_of_scope_since = now() WHERE id = $1 AND tenant_id = $2`,
				asset.String(), c.tenant.String()); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := r.db.ExecContext(t.Context(), `UPDATE exposure_events SET asset_id = $1 WHERE tenant_id = $2 AND details->>'domain' = $3`,
			asset.String(), c.tenant.String(), c.host); err != nil {
			t.Fatal(err)
		}
	}

	r.run(t)
	wantStates(t, r.states(t, tenant), map[string]string{
		"certificate_expiring gone.example.com": "active",
		"certificate_expiring kept.example.com": "resolved",
		"certificate_expired kept.example.com":  "active",
	})
	wantStates(t, r.states(t, other), map[string]string{
		"certificate_expiring gone.example.com": "resolved",
		"certificate_expired gone.example.com":  "active",
	})
}
