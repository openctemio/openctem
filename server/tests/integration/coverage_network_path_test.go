package integration

// A run closes a finding on an internal address only when it went there the
// same way as the run that found it (docs/specs/proxy-pool-destination.md).

import (
	"context"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func (r *v2Rig) mustExec(q string, args ...any) {
	r.t.Helper()
	if _, err := r.db.ExecContext(r.t.Context(), q, args...); err != nil {
		r.t.Fatalf("%v\n%s", err, q)
	}
}

// claimed is a claim of a job: the path recorded for claim number epoch
// ("" for none) of a job claimed last times.
type claimed struct {
	path        string
	epoch, last int
}

func TestCoverage_ClosesOnlyOnTheSameNetworkPath(t *testing.T) {
	const (
		internal = "https://10.20.30.40"
		public   = "https://203.0.113.9"
		name     = "https://app.example.com"
		direct   = "direct"
		poolA    = "11111111-1111-4111-8111-111111111111"
		poolB    = "22222222-2222-4222-8222-222222222222"
		assumed  = "The earlier scan did not record its network path. It was taken as direct, because no proxy pool is known for this organization."
	)
	once := func(path string) claimed { return claimed{path, 1, 1} }
	none := claimed{"", 0, 1}
	cases := []struct {
		name        string
		target      string
		first, next claimed
		// hadPool: the organization had a proxy pool, deleted since.
		hadPool, otherOrgHadPool, otherSensor, critical bool
		addresses                                       string // known of the name (json)
		// dnsRecord and resolvesTo: an address known of the name another way.
		dnsRecord, resolvesTo string
		closes, assumed       bool
	}{
		{name: "internal, direct both times", target: internal, first: once(direct), next: once(direct), hadPool: true, closes: true},
		{name: "internal, direct then into the network through a pool", target: internal, first: once(direct), next: once("all:" + poolA), hadPool: true},
		{name: "internal, through a pool then direct", target: internal, first: once("all:" + poolA), next: once(direct), hadPool: true},
		{name: "internal, through another pool", target: internal, first: once("all:" + poolA), next: once("all:" + poolB), hadPool: true},
		{name: "internal, through the same pool, deleted since", target: internal, first: once("all:" + poolA), next: once("all:" + poolA), hadPool: true, closes: true},
		{name: "internal, the pool now leads to the internet only", target: internal, first: once("all:" + poolA), next: once("public:" + poolA), hadPool: true},
		{name: "internal, a pool for public targets does not carry it", target: internal, first: once(direct), next: once("public:" + poolA), hadPool: true, closes: true},
		{name: "internal, another sensor on the same path", target: internal, first: once(direct), next: once(direct), hadPool: true, otherSensor: true, closes: true},
		{name: "internal, not recorded, never a pool", target: internal, first: none, next: once(direct), closes: true, assumed: true},
		{name: "internal, not recorded, never a pool, a critical finding", target: internal, first: none, next: once(direct), critical: true, assumed: true},
		{name: "internal, not recorded, another organization had a pool", target: internal, first: none, next: once(direct), otherOrgHadPool: true, closes: true, assumed: true},
		{name: "internal, not recorded, once a pool", target: internal, first: none, next: once(direct), hadPool: true},
		{name: "internal, recorded for an earlier claim only", target: internal, first: claimed{direct, 1, 2}, next: once(direct), hadPool: true},
		{name: "internal, claimed twice, the last one recorded", target: internal, first: claimed{direct, 2, 2}, next: once(direct), hadPool: true, closes: true},
		{name: "internal, this run is not recorded", target: internal, first: once(direct), next: none, hadPool: true},
		{name: "internal, an unknown record", target: internal, first: once("sideways"), next: once("sideways"), hadPool: true},
		{name: "public, another path", target: public, first: once(direct), next: once("all:" + poolA), hadPool: true, closes: true},
		{name: "public, not recorded, once a pool", target: public, first: none, next: once(direct), hadPool: true, closes: true},
		{name: "public, not recorded, never a pool", target: public, first: none, next: once(direct), closes: true},
		{name: "a name without a known address, another path", target: name, first: once(direct), next: once("all:" + poolA), hadPool: true},
		{name: "a name with public addresses, another path", target: name, addresses: `["203.0.113.9","2001:4860::1"]`, first: once(direct), next: once("all:" + poolA), hadPool: true, closes: true},
		{name: "a name with an internal address, another path", target: name, addresses: `["203.0.113.9","10.0.0.8"]`, first: once(direct), next: once("all:" + poolA), hadPool: true},
		{name: "a name with an internal address only in its DNS records, another path", target: name, addresses: `["203.0.113.9"]`, dnsRecord: "10.0.0.8", first: once(direct), next: once("all:" + poolA), hadPool: true},
		{name: "a name that resolves to an internal address, another path", target: name, addresses: `["203.0.113.9"]`, resolvesTo: "10.0.0.8", first: once(direct), next: once("all:" + poolA), hadPool: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			r, _ := newBindingV2Rig(t)
			r.svc.SetCoverageAutoResolve(ingest.CoverageAutoResolveEnforce, ingest.DefaultBlindingGuard())
			tn, other := r.newTenant("nuclei"), r.newTenant("nuclei")
			for org, had := range map[shared.ID]bool{tn.tenant: c.hadPool, other.tenant: c.otherOrgHadPool} {
				if had {
					r.mustExec(`INSERT INTO proxy_pools (id, tenant_id, name) VALUES (gen_random_uuid(), $1, 'gone')`, org.String())
					r.mustExec(`DELETE FROM proxy_pools WHERE tenant_id = $1`, org.String())
				}
			}
			claim := func(cmd shared.ID, by claimed) {
				var path, epoch any
				if by.path != "" {
					path, epoch = by.path, by.epoch
				}
				r.mustExec(`UPDATE commands SET lease_epoch = $2, network_path = $3, network_path_epoch = $4 WHERE id = $1`, cmd.String(), by.last, path, epoch)
			}

			first := r.checksCommand(tn, "", nil, nil, nil, c.target)
			claim(first, c.first)
			r.sendChecks(tn, first, ctis.CoverageFull, map[string]string{"a": c.target}, map[string]string{"high-template": "a"})
			if c.critical {
				r.mustExec(`UPDATE findings SET severity = 'critical' WHERE tenant_id = $1`, tn.tenant.String())
			}
			if c.addresses != "" {
				r.mustExec(`INSERT INTO assets (id, tenant_id, name, asset_type, properties) VALUES ($1, $2, 'app.example.com', 'subdomain', jsonb_build_object('ip_addresses', $3::jsonb))
					ON CONFLICT (tenant_id, name) DO UPDATE SET properties = assets.properties || EXCLUDED.properties`, shared.NewID().String(), tn.tenant.String(), c.addresses)
				// Another organization knows the same name by other addresses.
				r.mustExec(`INSERT INTO assets (id, tenant_id, name, asset_type, properties) VALUES ($1, $2, 'app.example.com', 'subdomain', '{"ip_addresses":["10.9.9.9"]}')`,
					shared.NewID().String(), other.tenant.String())
			}
			if c.dnsRecord != "" {
				r.mustExec(`UPDATE assets SET properties = properties || jsonb_build_object('dns_records', jsonb_build_array(jsonb_build_object('type', 'A', 'value', $2::text)))
					WHERE tenant_id = $1 AND name = 'app.example.com'`, tn.tenant.String(), c.dnsRecord)
			}
			if c.resolvesTo != "" {
				r.mustExec(`WITH ip AS (INSERT INTO assets (id, tenant_id, name, asset_type) VALUES (gen_random_uuid(), $1, $2, 'ip_address') RETURNING id)
					INSERT INTO asset_relationships (tenant_id, source_asset_id, target_asset_id, relationship_type)
					SELECT $1, a.id, ip.id, 'resolves_to' FROM assets a, ip WHERE a.tenant_id = $1 AND a.name = 'app.example.com'`, tn.tenant.String(), c.resolvesTo)
			}

			next := r.checksCommand(tn, "", nil, nil, nil, c.target)
			claim(next, c.next)
			if c.otherSensor {
				sensor := shared.NewID()
				r.mustExec(`INSERT INTO sensors (id, tenant_id, name, api_key_hash, api_key_prefix, status, health, execution_mode) VALUES ($1, $2, 'second', $3, 'p', 'active', 'unknown', 'daemon')`, sensor.String(), tn.tenant.String(), "h-"+sensor.String())
				r.mustExec(`UPDATE commands SET sensor_id = $2 WHERE id = $1`, first.String(), sensor.String())
			}
			r.sendChecks(tn, next, ctis.CoverageFull, nil, nil)
			// Twice: the sentence is written once.
			for range 2 {
				r.svc.EvaluateCommandCoverage(ctx, tn.tenant, next)
			}

			status, _ := r.checksStatus(tn, "high-template")
			if closed := status == "resolved"; closed != c.closes {
				t.Errorf("status %s, want closed = %v", status, c.closes)
			}
			count := func(q string, args ...any) (n int) {
				if err := r.db.QueryRowContext(t.Context(), q, args...).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			proposals := count(`SELECT count(*) FROM finding_closure_proposals WHERE tenant_id = $1`, tn.tenant.String())
			if want := map[bool]int{true: 1}[c.critical]; proposals != want {
				t.Errorf("%d closure proposals, want %d", proposals, want)
			}
			kept := count(`SELECT count(*) FROM finding_activities WHERE tenant_id = $1 AND source = 'place_not_covered' AND message LIKE '%network path%stays open%'`, tn.tenant.String())
			if want := map[bool]int{true: 1}[!c.closes && !c.critical]; kept != want {
				t.Errorf("%d timeline entries for a finding kept open, want %d", kept, want)
			}
			said := count(`SELECT count(*) FROM finding_activities WHERE tenant_id = $1 AND message = $2`, tn.tenant.String(), assumed)
			if want := map[bool]int{true: 1}[c.assumed]; said != want {
				t.Errorf("%d timeline entries for an assumed path, want %d", said, want)
			}
		})
	}
}

// One run judges findings of several earlier scans at once. A finding closes
// only when the run looked at its place again and, on an internal address,
// went there the same way: findings at one place, seen last over two paths,
// are judged each for itself.
func TestCoverage_PlaceAndNetworkPathTogether(t *testing.T) {
	const (
		internal = "https://10.20.30.40"
		public   = "https://203.0.113.9"
		direct   = "direct"
		pool     = "all:11111111-1111-4111-8111-111111111111"
	)
	ctx := context.Background()
	r, _ := newBindingV2Rig(t)
	r.svc.SetCoverageAutoResolve(ingest.CoverageAutoResolveEnforce, ingest.BlindingGuard{Ratio: 1, MinFindings: 1 << 30})
	tn := r.newTenant("nuclei")
	r.mustExec(`INSERT INTO proxy_pools (id, tenant_id, name) VALUES (gen_random_uuid(), $1, 'gone')`, tn.tenant.String())
	claim := func(cmd shared.ID, path string) {
		r.mustExec(`UPDATE commands SET lease_epoch = 1, network_path = $2, network_path_epoch = 1 WHERE id = $1`, cmd.String(), path)
	}
	found := []struct {
		rule, at, path string
		targets        []string
		closes         bool
	}{
		{"internal-direct", internal, direct, []string{internal}, true},
		{"internal-through-pool", internal, pool, []string{internal}, false},
		{"internal-other-port", internal + ":8443", direct, []string{internal, internal + ":8443"}, false},
		{"public-through-pool", public, pool, []string{public}, true},
		{"public-other-port-through-pool", public + ":8443", pool, []string{public, public + ":8443"}, false},
	}
	for _, f := range found {
		cmd := r.checksCommand(tn, "", nil, nil, nil, f.targets...)
		claim(cmd, f.path)
		r.sendChecks(tn, cmd, ctis.CoverageFull, map[string]string{"a": f.at}, map[string]string{f.rule: "a"})
	}
	next := r.checksCommand(tn, "", nil, nil, nil, internal, public)
	claim(next, direct)
	r.sendChecks(tn, next, ctis.CoverageFull, nil, nil)
	for range 2 { // the second time changes nothing
		r.svc.EvaluateCommandCoverage(ctx, tn.tenant, next)
		for _, f := range found {
			if status, _ := r.checksStatus(tn, f.rule); (status == "resolved") != f.closes {
				t.Errorf("%s: status %s, want closed = %v", f.rule, status, f.closes)
			}
		}
	}
}
