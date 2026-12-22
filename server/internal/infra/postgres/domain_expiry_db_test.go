package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/domainexpiry"
	"github.com/openctemio/openctem/server/pkg/domain/easmchange"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type expiryBench struct {
	t   *testing.T
	ctx context.Context
	db  *sql.DB
	svc *domainexpiry.Service
	dns *EASMDNSRepository
}

func newExpiryBench(t *testing.T) *expiryBench {
	sqlDB := openSensorDB(t)
	db := &DB{DB: sqlDB}
	alerts := NewEASMAlerter(db)
	repo := NewDomainExpiryRepository(db).WithAlerts(alerts)
	return &expiryBench{t: t, ctx: context.Background(), db: sqlDB, dns: NewEASMDNSRepository(db),
		svc: domainexpiry.NewService(repo, NewEASMExposureWriter(db, alerts), logger.NewNop())}
}

func (b *expiryBench) exec(q string, args ...any) {
	b.t.Helper()
	if _, err := b.db.ExecContext(b.ctx, q, args...); err != nil {
		b.t.Fatalf("%s: %v", q, err)
	}
}

// domain stores a domain asset with a registration looked up an hour ago.
func (b *expiryBench) domain(tenant shared.ID, name string, days int, status string) shared.ID {
	b.t.Helper()
	id := seedNamedAsset(b.ctx, b.t, b.dns, tenant, name, "domain", "active")
	b.answer(tenant, id, days, status)
	return id
}

func (b *expiryBench) answer(tenant, id shared.ID, days int, status string) {
	b.t.Helper()
	at := time.Now().UTC().Add(time.Duration(days)*24*time.Hour + time.Hour).Format(time.RFC3339)
	b.exec(`UPDATE assets SET properties = jsonb_build_object('expires_at', $2::text,
		'whois', jsonb_build_object('rdap_server', 'https://rdap.example/', 'expires_at', $2::text, 'status', $3::text)) WHERE id = $1`,
		id.String(), at, fmt.Sprintf(`["%s"]`, status))
	b.exec(`INSERT INTO asset_attribute_freshness (tenant_id, asset_id, class, observed_at, source, updated_at)
		VALUES ($1, $2, 'registration', now() - interval '1 hour', 'rdap', now())
		ON CONFLICT ON CONSTRAINT pk_asset_attribute_freshness DO UPDATE SET observed_at = EXCLUDED.observed_at`,
		tenant.String(), id.String())
}

func (b *expiryBench) attribution(tenant, id shared.ID, state string) {
	b.exec(`INSERT INTO asset_attributions (asset_id, tenant_id, state, confidence) VALUES ($1, $2, $3, 50)`, id.String(), tenant.String(), state)
}

func (b *expiryBench) run(tenant shared.ID) {
	b.t.Helper()
	if _, err := b.svc.CheckTenant(b.ctx, tenant); err != nil {
		b.t.Fatal(err)
	}
}

// states maps "<domain> <event type>" to its state and severity.
func (b *expiryBench) states(tenant shared.ID) map[string]string {
	b.t.Helper()
	rows, err := b.db.QueryContext(b.ctx, `SELECT details->>'domain', event_type, state, severity FROM exposure_events
		WHERE tenant_id = $1 AND source = 'domain_registration'`, tenant.String())
	if err != nil {
		b.t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var d, typ, st, sev string
		if err := rows.Scan(&d, &typ, &st, &sev); err != nil {
			b.t.Fatal(err)
		}
		out[d+" "+typ] = st + " " + sev
	}
	if err := rows.Err(); err != nil {
		b.t.Fatal(err)
	}
	return out
}

func (b *expiryBench) want(tenant shared.ID, want map[string]string) {
	b.t.Helper()
	got := b.states(tenant)
	if fmt.Sprint(got) != fmt.Sprint(want) {
		b.t.Fatalf("exposures = %v, want %v", got, want)
	}
}

// Which domains count: the organization's own, never another organization's,
// a name in review, a rejected or a deleted one. Requires DATABASE_URL.
func TestDomainExpiryWhoseDomain(t *testing.T) {
	b := newExpiryBench(t)
	tenant, other := seedTestTenant(b.ctx, t, b.db), seedTestTenant(b.ctx, t, b.db)
	b.domain(tenant, "ours-expiry.com", 10, "active")
	stale := b.domain(tenant, "stale-expiry.com", 3, "active")
	b.exec(`UPDATE assets SET status = 'stale' WHERE id = $1`, stale.String())
	b.attribution(tenant, b.domain(tenant, "review-expiry.com", 10, "active"), "needs_review")
	b.attribution(tenant, b.domain(tenant, "rejected-expiry.com", 10, "active"), "rejected")
	b.exec(`UPDATE assets SET deleted_at = now() WHERE id = $1`, b.domain(tenant, "deleted-expiry.com", 10, "active").String())
	b.domain(tenant, "later-expiry.com", 200, "active")
	b.domain(tenant, "releasing-expiry.com", 200, "redemption period")
	b.domain(other, "theirs-expiry.com", 10, "active")
	b.domain(other, "ours-expiry.com", 10, "active")

	b.run(tenant)
	b.want(tenant, map[string]string{
		"ours-expiry.com domain_expiring": "active medium", "stale-expiry.com domain_expiring": "active high",
		"releasing-expiry.com domain_expired": "active critical",
	})
	b.want(other, map[string]string{})

	// Renewing ours leaves the other organization's exposure alone.
	b.run(other)
	b.exec(`UPDATE assets SET properties = '{"expires_at":"2099-01-01T00:00:00Z"}' WHERE tenant_id = $1`, tenant.String())
	b.run(tenant)
	if got := b.states(tenant)["ours-expiry.com domain_expiring"]; got != "resolved medium" {
		t.Fatalf("ours = %q", got)
	}
	if got := b.states(other)["ours-expiry.com domain_expiring"]; got != "active medium" {
		t.Fatalf("theirs = %q", got)
	}
	var history int
	if err := b.db.QueryRowContext(b.ctx, `SELECT count(*) FROM exposure_state_history h JOIN exposure_events e ON e.id = h.exposure_event_id
		WHERE e.tenant_id = $1 AND h.new_state = 'resolved' AND h.changed_by IS NULL`, tenant.String()).Scan(&history); err != nil || history != 3 {
		t.Fatalf("history = %d, %v", history, err)
	}
}

// A person's decision stands; a rejected name's exposure is resolved with the
// other exposures of the name; a re-created asset gets the exposure back.
func TestDomainExpiryDecisionsAndRelink(t *testing.T) {
	b := newExpiryBench(t)
	tenant := seedTestTenant(b.ctx, t, b.db)
	id := b.domain(tenant, "accepted-expiry.com", 10, "active")
	b.run(tenant)
	b.exec(`UPDATE exposure_events SET state = 'accepted' WHERE tenant_id = $1`, tenant.String())
	b.run(tenant)
	b.want(tenant, map[string]string{"accepted-expiry.com domain_expiring": "accepted medium"})
	b.answer(tenant, id, 300, "active")
	b.run(tenant)
	b.want(tenant, map[string]string{"accepted-expiry.com domain_expiring": "accepted medium"})

	second := seedTestTenant(b.ctx, t, b.db)
	first := b.domain(second, "again-expiry.com", 10, "active")
	b.run(second)
	b.exec(`UPDATE assets SET deleted_at = now(), name = 'gone-expiry.com' WHERE id = $1`, first.String())
	again := b.domain(second, "again-expiry.com", 10, "active")
	b.run(second)
	var asset string
	if err := b.db.QueryRowContext(b.ctx, `SELECT asset_id FROM exposure_events WHERE tenant_id = $1`, second.String()).Scan(&asset); err != nil || asset != again.String() {
		t.Fatalf("asset = %s, want %s (%v)", asset, again, err)
	}
	if n, err := NewExposureRepository(&DB{DB: b.db}).ResolveRejectedNames(b.ctx, second, []shared.ID{again}); err != nil || n != 1 {
		t.Fatalf("rejected: %d %v", n, err)
	}
}

// A domain in the window is looked up a day after its last lookup; a paused
// lookup, a domain outside the window and another organization keep theirs.
func TestDomainExpiryLooksUpSooner(t *testing.T) {
	b := newExpiryBench(t)
	tenant, other := seedTestTenant(b.ctx, t, b.db), seedTestTenant(b.ctx, t, b.db)
	due := func(tn, id shared.ID, state string) {
		b.exec(`INSERT INTO asset_coverage (tenant_id, asset_id, capability, state, last_success_at, next_due_at)
			VALUES ($1, $2, 'lookup.rdap', $3, now() - interval '2 hours', now() + interval '5 days')`, tn.String(), id.String(), state)
	}
	soon := b.domain(tenant, "soon-expiry.com", 10, "active")
	paused := b.domain(tenant, "paused-expiry.com", 10, "active")
	later := b.domain(tenant, "later-expiry.com", 200, "active")
	theirs := b.domain(other, "soon-expiry.com", 10, "active")
	due(tenant, soon, "covered")
	due(tenant, paused, "paused")
	due(tenant, later, "covered")
	due(other, theirs, "covered")
	b.run(tenant)
	for name, c := range map[string]struct {
		id   shared.ID
		soon bool
	}{"in the window": {soon, true}, "paused": {paused, false}, "outside": {later, false}, "another organization": {theirs, false}} {
		var within bool
		if err := b.db.QueryRowContext(b.ctx, `SELECT next_due_at < now() + interval '1 day' FROM asset_coverage WHERE asset_id = $1`, c.id.String()).Scan(&within); err != nil {
			t.Fatal(err)
		}
		if within != c.soon {
			t.Errorf("%s: due within a day = %v, want %v", name, within, c.soon)
		}
	}
}

// Both types are one kind of change, on the page and in the digest.
func TestDomainExpiryIsATypedChange(t *testing.T) {
	b := newExpiryBench(t)
	tenant := seedTestTenant(b.ctx, t, b.db)
	b.domain(tenant, "change-expiry.com", 10, "active")
	b.domain(tenant, "change-expired.com", 200, "pending delete")
	b.run(tenant)
	now := time.Now().UTC()
	page, err := NewEASMChangeRepository(&DB{DB: b.db}).ListChanges(b.ctx, tenant, nil,
		easmchange.Query{From: now.Add(-time.Hour), To: now.Add(time.Hour), Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 2 || page.Counts[easmchange.KindDomainExpiring] != 2 {
		t.Fatalf("total %d counts %v", page.Total, page.Counts)
	}
}
