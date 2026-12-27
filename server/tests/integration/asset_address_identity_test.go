package integration

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// addressHost is a host of a report with its addresses.
type addressHost struct {
	name      string
	machineID string
	ips       []string
}

type addressRig struct {
	v      *v2Rig
	assets *assetapp.AssetService
	tenant shared.ID
}

func (r *addressRig) report(t *testing.T, hosts ...addressHost) {
	t.Helper()
	rep := &ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: "nmap"},
		Metadata: ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: time.Now().UTC()}}
	refs := map[string]string{}
	for i, h := range hosts {
		ref := fmt.Sprintf("h%d", i)
		a := ctis.Asset{ID: ref, Type: ctis.AssetTypeHost, Value: h.name}
		if h.machineID != "" {
			a.Identifiers = &ctis.AssetIdentifiers{MachineID: h.machineID}
		}
		rep.Assets = append(rep.Assets, a)
		for _, ip := range h.ips {
			if refs[ip] == "" {
				refs[ip] = fmt.Sprintf("ip%d", len(refs))
				rep.Assets = append(rep.Assets, ctis.Asset{ID: refs[ip], Type: ctis.AssetTypeIPAddress, Value: ip})
			}
			rep.Relationships = append(rep.Relationships, ctis.Relationship{Type: ctis.RelHasAddress, FromRef: ref, ToRef: refs[ip]})
		}
	}
	tid := r.tenant
	out, err := r.v.svc.Ingest(context.Background(), &sensor.Sensor{TenantID: &tid, Type: sensor.SensorTypeWorker, Status: sensor.SensorStatusActive},
		ingest.Input{Report: rep, Options: ingest.Options{Binding: ingest.TrustedBinding()}})
	if err != nil || len(out.Errors) > 0 {
		t.Fatalf("ingest: %v %v", err, out)
	}
}

func (r *addressRig) list(t *testing.T, q string) []string {
	t.Helper()
	rows, err := r.v.db.QueryContext(t.Context(), q, r.tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func (r *addressRig) hosts(t *testing.T) []string {
	t.Helper()
	return r.list(t, `SELECT name FROM assets WHERE tenant_id=$1 AND asset_type='host' ORDER BY name`)
}

func (r *addressRig) exec(t *testing.T, q string) {
	t.Helper()
	if _, err := r.v.db.ExecContext(t.Context(), q, r.tenant.String()); err != nil {
		t.Fatal(err)
	}
}

// Which address makes two hosts one asset (docs/specs/asset-address-identity.md).
func TestAddressIdentity(t *testing.T) {
	base := &addressRig{}
	base.v = newV2RigWith(t, ingest.DefaultBlindingGuard(), func(s *ingest.Service, db *postgres.DB) {
		repo, dedup := postgres.NewAssetRepository(db), postgres.NewAssetDedupRepository(db)
		s.SetCorrelator(ingest.NewAssetCorrelator(repo, logger.NewNop(), ingest.CorrelationConfig{}))
		s.SetDedupEnqueuer(dedup)
		s.SetIdentityStore(postgres.NewAssetIdentifierRepository(db, repo), dedup)
		base.assets = assetapp.NewAssetService(repo, logger.NewNop())
	})
	fresh := func() *addressRig {
		return &addressRig{v: base.v, assets: base.assets, tenant: base.v.newTenant("nmap").tenant}
	}
	h := func(name string, ips ...string) addressHost { return addressHost{name: name, ips: ips} }
	const a, b, c = "a.example.com", "b.example.com", "c.example.com"
	idA, idB := "11111111111111111111111111111111", "22222222222222222222222222222222"
	many := []string{"10.0.0.5"}
	for i := range 20 {
		many = append(many, fmt.Sprintf("127.0.0.%d", i+1))
	}

	for _, tc := range []struct {
		name  string
		first []addressHost
		again []addressHost
		later bool // eight days between the two reports
		want  []string
	}{
		{name: "S1 only loopback", first: []addressHost{h(a, "127.0.0.1")}, again: []addressHost{h(b, "127.0.0.1")}, want: []string{a, b}},
		{name: "S1 only loopback, IPv6", first: []addressHost{h(a, "::1")}, again: []addressHost{h(b, "::1")}, want: []string{a, b}},
		{name: "S2 loopback beside own addresses", first: []addressHost{h(a, "127.0.0.1", "10.0.0.1")}, again: []addressHost{h(b, "127.0.0.1", "10.0.0.2")}, want: []string{a, b}},
		{name: "S3 link-local", first: []addressHost{h(a, "10.0.0.1", "169.254.10.20")}, again: []addressHost{h(b, "10.0.0.2", "169.254.10.20")}, want: []string{a, b}},
		{name: "S3 link-local, IPv6", first: []addressHost{h(a, "10.0.0.1", "fe80::1")}, again: []addressHost{h(b, "10.0.0.2", "fe80::1")}, want: []string{a, b}},
		{name: "S4 carrier NAT", first: []addressHost{h(a, "100.64.0.5")}, again: []addressHost{h(b, "100.64.0.5")}, want: []string{a, b}},
		{name: "S5 the same host again", first: []addressHost{h(a, "127.0.0.1")}, again: []addressHost{h(a, "127.0.0.1")}, want: []string{a}},
		{name: "S7 private address", first: []addressHost{h(a, "10.0.0.5")}, again: []addressHost{h(b, "10.0.0.5")}, want: []string{b}},
		{name: "S7 bridge range", first: []addressHost{h(a, "172.17.0.1")}, again: []addressHost{h(b, "172.17.0.1")}, want: []string{b}},
		{name: "S7 public address", first: []addressHost{h(a, "203.0.113.9")}, again: []addressHost{h(b, "203.0.113.9")}, want: []string{b}},
		{name: "S8 after the window", first: []addressHost{h(a, "10.0.0.5")}, again: []addressHost{h(b, "10.0.0.5")}, later: true, want: []string{a, b}},
		{name: "S9 other machine id", first: []addressHost{{a, idA, []string{"10.0.0.5"}}}, again: []addressHost{{b, idB, []string{"10.0.0.5"}}}, want: []string{a, b}},
		{name: "S10 floating address", first: []addressHost{h(a, "10.0.0.1"), h(b, "10.0.0.2")}, again: []addressHost{h(a, "10.0.0.1", "10.0.0.9"), h(b, "10.0.0.2", "10.0.0.9")}, want: []string{a, b}},
		{name: "S15 over the limit", first: []addressHost{h(a, "10.0.0.5")}, again: []addressHost{h(b, many...)}, want: []string{a, b}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := fresh()
			r.report(t, tc.first...)
			if tc.later {
				r.exec(t, `UPDATE asset_identifiers SET first_seen=first_seen-interval '8 days', last_seen=last_seen-interval '8 days' WHERE tenant_id=$1`)
				r.exec(t, `UPDATE assets SET first_seen=first_seen-interval '8 days', last_seen=last_seen-interval '8 days' WHERE tenant_id=$1`)
			}
			r.report(t, tc.again...)
			if got := r.hosts(t); !slices.Equal(got, tc.want) {
				t.Errorf("hosts = %v, want %v", got, tc.want)
			}
		})
	}

	t.Run("S6 the address stays on the asset", func(t *testing.T) {
		r := fresh()
		r.report(t, h(a, "10.0.0.1", "127.0.0.1", "169.254.10.20"))
		got := r.list(t, `SELECT jsonb_array_elements_text(properties->'ip_addresses') FROM assets WHERE tenant_id=$1 AND asset_type='host'`)
		slices.Sort(got)
		if !slices.Equal(got, []string{"10.0.0.1", "127.0.0.1", "169.254.10.20"}) {
			t.Errorf("addresses = %v", got)
		}
	})

	t.Run("S11 two known hosts have the address", func(t *testing.T) {
		r := fresh()
		r.report(t, addressHost{a, idA, []string{"10.0.0.9"}}, addressHost{b, idB, []string{"10.0.0.9"}})
		r.report(t, h(c, "10.0.0.9"))
		if got := r.hosts(t); !slices.Equal(got, []string{a, b, c}) {
			t.Errorf("hosts = %v", got)
		}
		if got := r.list(t, `SELECT reason FROM asset_dedup_review WHERE tenant_id=$1 AND status='pending'`); !slices.Equal(got, []string{"shared_ip"}) {
			t.Errorf("reviews = %v", got)
		}
	})

	t.Run("S12 joined before", func(t *testing.T) {
		r := fresh()
		// The state an earlier version left: one asset with the second name.
		r.report(t, h(b, "127.0.0.1", "10.0.0.2"))
		r.exec(t, `UPDATE assets SET properties = properties || '{"aliases":["a.example.com"]}' WHERE tenant_id=$1 AND asset_type='host'`)
		r.exec(t, `INSERT INTO asset_identifiers (tenant_id, asset_id, kind, value, strong)
			SELECT tenant_id, id, 'ip', '169.254.10.20', false FROM assets WHERE tenant_id=$1 AND asset_type='host'`)
		const joined = `SELECT id::text||name||(properties->'ip_addresses')::text FROM assets WHERE tenant_id=$1 AND name='b.example.com'`
		before := r.list(t, joined)
		r.report(t, h(a, "127.0.0.1", "169.254.10.20"))
		if got := r.hosts(t); !slices.Equal(got, []string{a, b}) {
			t.Errorf("hosts = %v", got)
		}
		if after := r.list(t, joined); len(before) != 1 || !slices.Equal(before, after) {
			t.Errorf("the joined asset changed: %v, then %v", before, after)
		}
	})

	t.Run("S14 a person adds the address", func(t *testing.T) {
		r := fresh()
		// A host that records two addresses with no asset of their own.
		r.exec(t, `INSERT INTO assets (tenant_id, name, asset_type, status, properties)
			VALUES ($1, 'a.example.com', 'host', 'active', '{"ip_addresses":["169.254.1.1","10.0.0.7"]}')`)
		for ip, refused := range map[string]bool{"169.254.1.1": false, "10.0.0.7": true} {
			_, err := r.assets.CreateAsset(context.Background(), assetapp.CreateAssetInput{TenantID: r.tenant.String(), Name: ip, Type: "ip_address", Criticality: "low"})
			var dup *assetapp.DuplicateAssetError
			if errors.As(err, &dup) != refused || (!refused && err != nil) {
				t.Errorf("adding %s: %v, want refused as a duplicate: %v", ip, err, refused)
			}
		}
	})
}
