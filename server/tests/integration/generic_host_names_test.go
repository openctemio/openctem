package integration

import (
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Machines with a name many machines share (docs/specs/generic-host-names.md).
func TestGenericHostNames(t *testing.T) {
	base := &addressRig{}
	base.v = newV2RigWith(t, ingest.DefaultBlindingGuard(), func(s *ingest.Service, db *postgres.DB) {
		repo, dedup := postgres.NewAssetRepository(db), postgres.NewAssetDedupRepository(db)
		s.SetCorrelator(ingest.NewAssetCorrelator(repo, logger.NewNop(), ingest.CorrelationConfig{}))
		s.SetDedupEnqueuer(dedup)
		s.SetRelationshipRepository(postgres.NewAssetRelationshipRepository(db))
		s.SetIdentityStore(postgres.NewAssetIdentifierRepository(db, repo), dedup)
	})
	h := func(name string, ips ...string) addressHost { return addressHost{name: name, ips: ips} }
	const idA, idB = "11111111111111111111111111111111", "22222222222222222222222222222222"
	const second = "localhost#10.0.0.6"

	for _, tc := range []struct {
		name    string
		reports [][]addressHost
		later   bool // eight days before the last report
		want    []string
	}{
		{name: "S1 same address", reports: [][]addressHost{{h("localhost", "10.0.0.5")}, {h("localhost", "10.0.0.5")}}, want: []string{"localhost"}},
		{name: "S2 other address, twice", reports: [][]addressHost{{h("localhost", "10.0.0.5")}, {h("localhost", "10.0.0.6")}, {h("localhost", "10.0.0.6")}}, want: []string{"localhost", second}},
		{name: "S3 other address, IPv6", reports: [][]addressHost{{h("ubuntu", "10.0.0.5")}, {h("ubuntu", "2001:db8::6")}, {h("ubuntu", "2001:db8::6")}}, want: []string{"ubuntu", "ubuntu#2001:db8::6"}},
		{name: "S4 both in one report", reports: [][]addressHost{{h("ubuntu", "10.0.0.5"), h("ubuntu", "10.0.0.6")}}, want: []string{"ubuntu", "ubuntu#10.0.0.6"}},
		{name: "S5 other machine id", reports: [][]addressHost{{{"ubuntu", idA, []string{"10.0.0.5"}}}, {{"ubuntu", idB, []string{"10.0.0.5"}}}}, want: []string{"ubuntu", "ubuntu#10.0.0.5"}},
		{name: "S6 same machine id", reports: [][]addressHost{{{"ubuntu", idA, []string{"10.0.0.5"}}}, {{"ubuntu", idA, []string{"10.0.0.9"}}}}, want: []string{"ubuntu"}},
		{name: "S7 no address of its own", reports: [][]addressHost{{h("localhost", "127.0.0.1")}, {h("localhost", "127.0.0.1")}}, want: []string{"localhost"}},
		{name: "S8 known under its real name", reports: [][]addressHost{{h("localhost", "10.0.0.5"), h("db01", "10.0.0.6")}, {h("localhost", "10.0.0.6")}}, want: []string{"db01", "localhost"}},
		{name: "S9 gets its real name", reports: [][]addressHost{{h("localhost", "10.0.0.5")}, {h("localhost", "10.0.0.6")}, {h("db01", "10.0.0.6")}}, want: []string{"db01", "localhost"}},
		{name: "S10 after the window", reports: [][]addressHost{{h("localhost", "10.0.0.5")}, {h("localhost", "10.0.0.6")}, {h("localhost", "10.0.0.6")}}, later: true, want: []string{"localhost", second}},
		{name: "S14 an ordinary name", reports: [][]addressHost{{h("web01", "10.0.0.5")}, {h("web01", "10.0.0.6")}}, want: []string{"web01"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &addressRig{v: base.v, tenant: base.v.newTenant("nmap").tenant}
			for i, hosts := range tc.reports {
				if tc.later && i == len(tc.reports)-1 {
					r.exec(t, `UPDATE asset_identifiers SET first_seen=first_seen-interval '8 days', last_seen=last_seen-interval '8 days' WHERE tenant_id=$1`)
					r.exec(t, `UPDATE assets SET first_seen=first_seen-interval '8 days', last_seen=last_seen-interval '8 days' WHERE tenant_id=$1`)
				}
				r.report(t, hosts...)
			}
			if got := r.hosts(t); !slices.Equal(got, tc.want) {
				t.Errorf("hosts = %v, want %v", got, tc.want)
			}
		})
	}

	t.Run("S4 each keeps its own address and edge", func(t *testing.T) {
		r := &addressRig{v: base.v, tenant: base.v.newTenant("nmap").tenant}
		r.report(t, h("ubuntu", "10.0.0.5"), h("ubuntu", "10.0.0.6"))
		if got := r.list(t, `SELECT name||' '||(properties->'ip_addresses')::text FROM assets WHERE tenant_id=$1 AND asset_type='host' ORDER BY name`); !slices.Equal(got,
			[]string{`ubuntu ["10.0.0.5"]`, `ubuntu#10.0.0.6 ["10.0.0.6"]`}) {
			t.Errorf("addresses = %v", got)
		}
		if got := r.list(t, `SELECT s.name||' '||d.name FROM asset_relationships e JOIN assets s ON s.id=e.source_asset_id JOIN assets d ON d.id=e.target_asset_id
			WHERE e.tenant_id=$1 AND s.asset_type='host' AND d.asset_type='ip_address' ORDER BY 1`); !slices.Equal(got, []string{"ubuntu 10.0.0.5", "ubuntu#10.0.0.6 10.0.0.6"}) {
			t.Errorf("edges = %v", got)
		}
	})

	t.Run("S11 an exclusion by name shows on both", func(t *testing.T) {
		status := `SELECT a.name||' '||` + assetlist.ScopeStatusSQL("a") + ` FROM assets a WHERE a.tenant_id=$1 AND a.asset_type='host' ORDER BY a.name`
		r := &addressRig{v: base.v, tenant: base.v.newTenant("nmap").tenant}
		r.report(t, h("ubuntu", "10.0.0.5"), h("ubuntu", "10.0.0.6"))
		r.exec(t, `INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status, approved_at) VALUES ($1,'domain','ubuntu','test','active',now())`)
		if got := r.list(t, status); !slices.Equal(got, []string{"ubuntu excluded", "ubuntu#10.0.0.6 excluded"}) {
			t.Errorf("scope status = %v", got)
		}
	})

	t.Run("S15 the second machine id is not added", func(t *testing.T) {
		r := &addressRig{v: base.v, tenant: base.v.newTenant("nmap").tenant}
		r.report(t, addressHost{name: "ubuntu", machineID: idA})
		r.report(t, addressHost{name: "ubuntu", machineID: idB})
		if got := r.list(t, `SELECT a.name||' '||i.value FROM asset_identifiers i JOIN assets a ON a.id=i.asset_id WHERE i.tenant_id=$1`); !slices.Equal(got, []string{"ubuntu " + idA}) {
			t.Errorf("identifiers = %v", got)
		}
	})

	t.Run("S13 no duplicate review", func(t *testing.T) {
		r := &addressRig{v: base.v, tenant: base.v.newTenant("nmap").tenant}
		both := []addressHost{{"ubuntu", idA, []string{"10.0.0.5"}}, {"ubuntu", idB, []string{"10.0.0.6"}}}
		r.report(t, both...)
		r.report(t, both...)
		if got := r.hosts(t); !slices.Equal(got, []string{"ubuntu", "ubuntu#10.0.0.6"}) {
			t.Errorf("hosts = %v", got)
		}
		if got := r.list(t, `SELECT reason FROM asset_dedup_review WHERE tenant_id=$1`); len(got) != 0 {
			t.Errorf("reviews = %v", got)
		}
	})
}
