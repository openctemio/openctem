package integration

// The asset limit refuses the new assets over it, never the known ones of the
// same report, and a report that lost assets to it proves nothing about what
// it did not list. The real entitlement service decides.

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/entitlement"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/limits"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

type limitRig struct {
	*v2Rig
	lims    *postgres.LimitsRepository
	checker *brokenLimits
}

// brokenLimits is the real checker until broken is set.
type brokenLimits struct {
	limits.Checker
	broken bool
}

func (b *brokenLimits) Headroom(ctx context.Context, tenantID shared.ID, key limits.Key) (int, error) {
	if b.broken {
		return 0, &limits.ErrLimitReached{Key: key, Unavailable: true}
	}
	return b.Checker.Headroom(ctx, tenantID, key)
}

func (b *brokenLimits) Check(ctx context.Context, tenantID shared.ID, key limits.Key, delta int) error {
	if b.broken {
		return &limits.ErrLimitReached{Key: key, Unavailable: true}
	}
	return b.Checker.Check(ctx, tenantID, key, delta)
}

func newLimitRig(t *testing.T) *limitRig {
	t.Helper()
	g := &limitRig{checker: &brokenLimits{}}
	var assets *postgres.AssetRepository
	g.v2Rig = newV2RigRepos(t, ingest.DefaultBlindingGuard(), &v2RigRepos{assets: func(r *postgres.AssetRepository) asset.Repository {
		assets = r
		return r
	}}, func(svc *ingest.Service, db *postgres.DB) {
		svc.SetGrants(postgres.NewSensorGrantRepository(db), nil)
		svc.SetCollectorAssets(postgres.NewCollectorAssetRepository(db))
		svc.SetAssetStateHistoryRepository(postgres.NewAssetStateHistoryRepository(db))
		svc.SetRelationshipRepository(postgres.NewAssetRelationshipRepository(db))
		g.lims = postgres.NewLimitsRepository(db)
	})
	g.checker.Checker = entitlement.NewService(g.lims, nil, nil)
	assets.SetLimits(g.checker)
	return g
}

func (g *limitRig) limit(tn v2Tenant, n int) {
	g.t.Helper()
	if err := g.lims.SetLimit(context.Background(), limits.Limit{TenantID: tn.tenant, Key: limits.Assets, Value: n,
		Origin: limits.OriginOperator, Reason: "test", SetAt: time.Now()}); err != nil {
		g.t.Fatal(err)
	}
}

func (g *limitRig) scan(tn v2Tenant, at time.Time, assets []ctis.Asset, findings ...ctis.Finding) (*ingest.Output, error) {
	g.t.Helper()
	targets := make([]string, len(assets))
	for i := range assets {
		targets[i] = assets[i].Value
	}
	tid := tn.tenant
	return g.svc.Ingest(context.Background(), &sensor.Sensor{ID: tn.sensor, TenantID: &tid, Type: sensor.SensorTypeWorker, Status: sensor.SensorStatusActive},
		ingest.Input{Report: &ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: "nuclei"}, Assets: assets, Findings: findings,
			Metadata: ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: at.UTC()}},
			Options: ingest.Options{Binding: ingest.Binding{Kind: ingest.BindingCommand, Targets: targets}}})
}

func hosts(names ...string) []ctis.Asset {
	out := make([]ctis.Asset, len(names))
	for i, n := range names {
		out[i] = ctis.Asset{ID: n, Type: ctis.AssetTypeHost, Value: n}
	}
	return out
}

func (g *limitRig) names(tn v2Tenant) string {
	g.t.Helper()
	var s string
	if err := g.db.QueryRowContext(context.Background(), `SELECT COALESCE(string_agg(name, ' ' ORDER BY name), '') FROM assets WHERE tenant_id = $1`,
		tn.tenant.String()).Scan(&s); err != nil {
		g.t.Fatal(err)
	}
	return s
}

func (g *limitRig) lastSeen(tn v2Tenant, name string) time.Time {
	g.t.Helper()
	var at time.Time
	if err := g.db.QueryRowContext(context.Background(), `SELECT last_seen FROM assets WHERE tenant_id = $1 AND name = $2`,
		tn.tenant.String(), name).Scan(&at); err != nil {
		g.t.Fatal(err)
	}
	return at
}

func TestIngest_AssetLimitRefusesOnlyTheNewOnesOverIt(t *testing.T) {
	g := newLimitRig(t)
	tn, other := g.newTenant("nuclei"), g.newTenant("nuclei")
	old := time.Now().Add(-48 * time.Hour)
	if _, err := g.scan(tn, old, hosts("known.example.com")); err != nil {
		t.Fatal(err)
	}
	g.limit(tn, 2)

	finding := func(rule, ref string) ctis.Finding {
		return ctis.Finding{Type: ctis.FindingTypeVulnerability, Title: rule, Severity: ctis.SeverityHigh, RuleID: rule, AssetRef: ref}
	}
	out, err := g.scan(tn, time.Now(), hosts("b-first.example.com", "known.example.com", "a-second.example.com"),
		finding("on-first", "b-first.example.com"), finding("on-known", "known.example.com"), finding("on-refused", "a-second.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	// Report order decides, not the name.
	if got := g.names(tn); got != "b-first.example.com known.example.com" {
		t.Errorf("stored %q, want the known asset and the first new one", got)
	}
	if out.AssetsCreated != 1 || out.AssetsUpdated != 1 {
		t.Errorf("created %d updated %d, want 1 and 1", out.AssetsCreated, out.AssetsUpdated)
	}
	if age := time.Since(g.lastSeen(tn, "known.example.com")); age > time.Hour {
		t.Errorf("the known asset was last seen %s ago: its update was lost", age.Round(time.Hour))
	}
	if !out.DroppedItems() {
		t.Error("a report that lost an asset to the limit counts as complete")
	}
	var stored, refused int
	if err := g.db.QueryRowContext(context.Background(), `SELECT (SELECT count(*) FROM findings WHERE tenant_id = $1),
		(SELECT count(*) FROM ingest_receipt_items WHERE tenant_id = $1 AND reason_code = 'over_limit' AND disposition = 'rejected')`,
		tn.tenant.String()).Scan(&stored, &refused); err != nil {
		t.Fatal(err)
	}
	if stored != 2 || refused != 1 {
		t.Errorf("%d findings stored and %d refused as over_limit, want 2 and 1", stored, refused)
	}

	// Lowered below what is in use: known assets are still updated.
	g.limit(tn, 1)
	if _, err := g.scan(tn, old.Add(time.Hour), hosts("known.example.com", "c.example.com")); err != nil {
		t.Fatal(err)
	}
	if got := g.names(tn); got != "b-first.example.com known.example.com" {
		t.Errorf("over the limit: stored %q", got)
	}
	// Another organization is not affected.
	if _, err := g.scan(other, time.Now(), hosts("x1.example.com", "x2.example.com", "x3.example.com")); err != nil {
		t.Fatal(err)
	}
	if got := len(strings.Fields(g.names(other))); got != 3 {
		t.Errorf("another organization stored %d assets, want 3", got)
	}
}

func TestIngest_UnreadableAssetLimitIsRetried(t *testing.T) {
	g := newLimitRig(t)
	tn := g.newTenant("nuclei")
	if _, err := g.scan(tn, time.Now().Add(-48*time.Hour), hosts("known.example.com")); err != nil {
		t.Fatal(err)
	}
	g.checker.broken = true
	if _, err := g.scan(tn, time.Now(), hosts("known.example.com", "new.example.com")); !errors.Is(err, ingest.ErrRetryLater) {
		t.Fatalf("an unreadable limit: %v, want a retry", err)
	}
	if got := g.names(tn); got != "known.example.com" {
		t.Fatalf("stored %q past an unreadable limit", got)
	}
	g.checker.broken = false
	if _, err := g.scan(tn, time.Now(), hosts("known.example.com", "new.example.com")); err != nil {
		t.Fatal(err)
	}
	if got := g.names(tn); got != "known.example.com new.example.com" {
		t.Fatalf("after the retry: %q", got)
	}
}

// Addresses a name resolves to share the room, after the reported assets.
func TestIngest_AssetLimitCountsDerivedAddresses(t *testing.T) {
	g := newLimitRig(t)
	tn := g.newTenant("nuclei")
	g.limit(tn, 2)
	name := ctis.Asset{ID: "d", Type: ctis.AssetTypeDomainName, Value: "example.org", Technical: dnsAddrs("example.org", "192.0.2.10", "192.0.2.11")}
	out, err := g.scan(tn, time.Now(), []ctis.Asset{name})
	if err != nil {
		t.Fatal(err)
	}
	if got := g.names(tn); len(strings.Fields(got)) != 2 || !strings.Contains(got, "example.org") {
		t.Errorf("stored %q, want the name and one address", got)
	}
	if !out.DroppedItems() {
		t.Error("a refused address left no trace on the report")
	}
}

// A complete report that lost assets to the limit marks nothing as gone, and
// neither does the next complete one: only an asset a complete, whole report
// leaves out is marked.
func TestIngest_AssetLimitMarksNothingGone(t *testing.T) {
	g := newLimitRig(t)
	tn := g.newTenant()
	col := g.addCollector(tn, sensor.TrustTrusted)
	at := time.Now().Add(-5 * time.Hour)
	vms := func(names ...string) []ctis.Asset {
		out := make([]ctis.Asset, len(names))
		for i, n := range names {
			out[i] = vcVM(n+".example.com", "poweredOn")
		}
		return out
	}
	want := func(step string, states map[string]string) {
		t.Helper()
		for n, status := range states {
			if s := g.assetState(tn, n+".example.com"); s.status != status || s.deleted {
				t.Errorf("%s: %s is %+v, want %s", step, n, s, status)
			}
		}
	}
	g.sendCollector(tn, col, vcReport("full", at, vms("vm1", "vm2", "vm3")...))
	g.limit(tn, 3)

	// At the limit: vm4 is refused, and vm3 is not listed.
	as := v2Tenant{tenant: tn.tenant, sensor: col, repo: tn.repo}
	rep := vcReport("full", at.Add(time.Hour), vms("vm1", "vm2", "vm4")...)
	st := g.sendWhole(as, g.openAs(as, shared.NewID().String(), "collector", nil, rep), rep)
	if st.Accepted.Assets != 2 || st.Rejected.Assets != 1 || len(st.Errors) != 1 || st.Errors[0].Code != "over_limit" {
		t.Errorf("report status: accepted %d rejected %d errors %+v, want 2, 1 and over_limit", st.Accepted.Assets, st.Rejected.Assets, st.Errors)
	}
	if st.State != protov2.StateCompleted {
		t.Errorf("report state %s", st.State)
	}
	want("at the limit", map[string]string{"vm1": "active", "vm2": "active", "vm3": "active"})
	if age := g.lastSeen(tn, "vm1.example.com").Sub(at); age < 30*time.Minute {
		t.Errorf("vm1 was not updated at the limit")
	}

	// Still at the limit, all known ones listed again.
	g.sendCollector(tn, col, vcReport("full", at.Add(2*time.Hour), vms("vm1", "vm2", "vm3", "vm4")...))
	want("still at the limit", map[string]string{"vm1": "active", "vm2": "active", "vm3": "active"})

	// Raised: the next complete report stores vm4 and marks nothing.
	g.limit(tn, 10)
	g.sendCollector(tn, col, vcReport("full", at.Add(3*time.Hour), vms("vm1", "vm2", "vm3", "vm4")...))
	want("raised", map[string]string{"vm1": "active", "vm2": "active", "vm3": "active", "vm4": "active"})

	// A whole complete report still marks what it leaves out.
	g.sendCollector(tn, col, vcReport("full", at.Add(4*time.Hour), vms("vm1", "vm2", "vm4")...))
	want("whole report", map[string]string{"vm1": "active", "vm2": "active", "vm3": "stale", "vm4": "active"})
}
