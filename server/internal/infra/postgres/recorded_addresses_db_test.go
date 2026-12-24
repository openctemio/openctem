package postgres

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The addresses recorded for a name: by a link or on the asset, whatever its
// type, for exact names and for everything under a parent.
func TestRecordedAddresses_DB(t *testing.T) {
	db := openScanDB(t)
	ctx := context.Background()
	repo := NewAttributionRepository(&DB{DB: db})
	tenant, other := seedScanTriggerTenant(ctx, t, db), seedScanTriggerTenant(ctx, t, db)
	seen := time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
	add := func(tid shared.ID, name, typ, props string) string {
		t.Helper()
		id := shared.NewID().String()
		if _, err := db.ExecContext(ctx, `INSERT INTO assets (id, tenant_id, name, asset_type, status, properties) VALUES ($1,$2,$3,$4,'active',$5::jsonb)`,
			id, tid.String(), name, typ, props); err != nil {
			t.Fatal(err)
		}
		return id
	}
	link := func(tid shared.ID, from, to, typ string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, `INSERT INTO asset_relationships (tenant_id, source_asset_id, target_asset_id, relationship_type, last_verified) VALUES ($1,$2,$3,$4,$5)`,
			tid.String(), from, to, typ, seen); err != nil {
			t.Fatal(err)
		}
	}
	ip1, ip2, gone := add(tenant, "203.0.113.1", "ip_address", `{}`), add(tenant, "203.0.113.2", "ip_address", `{}`), add(tenant, "203.0.113.9", "ip_address", `{}`)
	vpn := add(tenant, "vpn.example.com", "subdomain", `{"ip_addresses":["203.0.113.3"],"note":"x"}`)
	link(tenant, vpn, ip1, "resolves_to")
	link(tenant, vpn, gone, "resolves_to")
	link(tenant, vpn, ip2, "depends_on")
	add(tenant, "host.lab.example.com", "host", `{"ip":"10.1.0.4","resolved_ips":["203.0.113.4"]}`)
	add(tenant, "vm.cloud.example.com", "host", `{"private_ip":"10.1.0.8","public_ip":"203.0.113.8"}`)
	deep := add(tenant, "a.b.lab.example.com", "subdomain", `{}`)
	link(tenant, deep, ip2, "resolves_to")
	add(tenant, "notlab.example.com", "host", `{"ip_addresses":["203.0.113.5"]}`)
	old := add(tenant, "old.lab.example.com", "host", `{"ip_addresses":["203.0.113.6"]}`)
	if _, err := db.ExecContext(ctx, `UPDATE assets SET deleted_at = now() WHERE id = ANY(ARRAY[$1,$2]::uuid[])`, old, gone); err != nil {
		t.Fatal(err)
	}
	// Every stored type, and names in capitals or with a trailing dot.
	for i, k := range []struct{ typ, sub string }{{"host", ""}, {"host", "compute"}, {"network", ""}, {"network", "firewall"}, {"network", "load_balancer"},
		{"domain", ""}, {"service", ""}, {"ip_address", ""}, {"application", ""}, {"unclassified", ""}} {
		name := fmt.Sprintf("T%d.Types.Example.COM", i)
		if i%2 == 1 {
			name += "."
		}
		id := add(tenant, name, k.typ, `{"ip_addresses":["198.51.100.1"],"private_ip":"10.1.0.9","public_ip":"198.51.100.2"}`)
		if _, err := db.ExecContext(ctx, `UPDATE assets SET sub_type = $2 WHERE id = $1`, id, k.sub); err != nil {
			t.Fatal(err)
		}
		for how, q := range map[string][2][]string{"exact": {{fmt.Sprintf("t%d.types.example.com", i)}, nil}, "under": {nil, {"types.example.com"}}} {
			got, err := repo.RecordedAddresses(ctx, tenant, q[0], q[1])
			if err != nil || !slices.ContainsFunc(got, func(a scopedom.RecordedAddress) bool { return a.Name == name && a.Address == "198.51.100.1" }) {
				t.Errorf("%s %s, %s: %v (%v)", k.typ, k.sub, how, got, err)
			}
		}
	}
	add(other, "vpn.example.com", "host", `{"ip_addresses":["203.0.113.7"]}`)

	for _, c := range []struct {
		names, parents, want []string
	}{
		{[]string{"vpn.example.com"}, nil, []string{"vpn.example.com 203.0.113.1 2026-12-20", "vpn.example.com 203.0.113.3 0001-01-01"}},
		{nil, []string{"lab.example.com"}, []string{"a.b.lab.example.com 203.0.113.2 2026-12-20", "host.lab.example.com 10.1.0.4 0001-01-01", "host.lab.example.com 203.0.113.4 0001-01-01"}},
		{[]string{"vpn.example.com"}, []string{"b.lab.example.com", "none.example"}, []string{"a.b.lab.example.com 203.0.113.2 2026-12-20", "vpn.example.com 203.0.113.1 2026-12-20", "vpn.example.com 203.0.113.3 0001-01-01"}},
		{[]string{"vm.cloud.example.com"}, nil, []string{"vm.cloud.example.com 10.1.0.8 0001-01-01", "vm.cloud.example.com 203.0.113.8 0001-01-01"}},
		{nil, nil, nil},
	} {
		got, err := repo.RecordedAddresses(ctx, tenant, c.names, c.parents)
		if err != nil {
			t.Fatal(err)
		}
		var have []string
		for _, a := range got {
			have = append(have, fmt.Sprintf("%s %s %s", a.Name, a.Address, a.SeenAt.UTC().Format(time.DateOnly)))
		}
		slices.Sort(have)
		have = slices.Compact(have)
		if !slices.Equal(have, c.want) {
			t.Errorf("%v under %v:\n got %v\nwant %v", c.names, c.parents, have, c.want)
		}
	}

	// Every address the product keeps for an asset (asset_ip_addresses) is
	// read for its name, whatever the type and the property it came from.
	got, err := repo.RecordedAddresses(ctx, tenant, nil, []string{"example.com"})
	if err != nil {
		t.Fatal(err)
	}
	read := map[string]bool{}
	for _, a := range got {
		read[a.Name+" "+a.Address] = true
	}
	rows, err := db.QueryContext(ctx, `SELECT a.name, host(x.addr) FROM asset_ip_addresses x JOIN assets a ON a.id = x.asset_id AND a.tenant_id = x.tenant_id
		WHERE x.tenant_id = $1 AND lower(a.name) LIKE '%.example.com%'`, tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	kept := 0
	for rows.Next() {
		var name, addr string
		if err := rows.Scan(&name, &addr); err != nil {
			t.Fatal(err)
		}
		if kept++; !read[name+" "+addr] {
			t.Errorf("%s has the address %s, which is not read", name, addr)
		}
	}
	if err := rows.Err(); err != nil || kept < 15 {
		t.Fatalf("%d addresses kept, want 15 or more: three for each machine (%v)", kept, err)
	}
}
