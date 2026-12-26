package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Where a host is decides only for a finding seen from another zone or over
// another path. A scan that repeats the zone and the path of the earlier one,
// the usual case, asks for no address.
func TestNetworkPath_AsksForAddressesOnlyWhereTheyDecide_DB(t *testing.T) {
	const (
		direct = "direct"
		poolA  = "all:11111111-1111-4111-8111-111111111111"
	)
	db, log := openCountedDB(t)
	repo := NewFindingRepository(&DB{DB: db})
	for _, c := range []struct {
		name        string
		first, next string // recorded path, "" for none
		// hadPool: the organization had a proxy pool. otherZone: the run was in another scan zone.
		hadPool, otherZone bool
		asks, asksToNote   int
	}{
		{name: "direct both times", first: direct, next: direct},
		{name: "direct both times, once a pool", first: direct, next: direct, hadPool: true},
		{name: "through the same pool", first: poolA, next: poolA, hadPool: true},
		{name: "neither recorded, never a pool", asksToNote: 1},
		{name: "earlier path not recorded, never a pool", next: direct, asksToNote: 1},
		{name: "earlier path not recorded, once a pool", next: direct, hadPool: true, asks: 1},
		{name: "another path", first: direct, next: poolA, hadPool: true, asks: 1},
		{name: "another zone", first: direct, next: direct, otherZone: true, asks: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			f := newCoverageFixture(t)
			if c.hadPool {
				f.exec(t, `INSERT INTO proxy_pools (id, tenant_id, name) VALUES (gen_random_uuid(), $1, 'gone')`, f.tenant)
			}
			claim := func(cmd shared.ID, path string) {
				if path != "" {
					f.exec(t, `UPDATE commands SET network_path = $2, network_path_epoch = lease_epoch WHERE id = $1`, cmd, path)
				}
			}
			first, report := f.run(t, f.scan, "completed", f.host)
			claim(first, c.first)
			finding := f.finding(t, f.host, "nuclei", report, nil)
			next, _ := f.run(t, f.scan, "completed", f.host)
			claim(next, c.next)
			if c.otherZone {
				f.exec(t, `UPDATE commands SET scan_zone_id = gen_random_uuid() WHERE id = $1`, next)
			}
			asked := func() int { return log.count("asset_ip_addresses") }

			log.reset()
			same, other, err := repo.splitByPlace(ctx, f.tenant, ingestreport.CoverageQuery{CommandID: next, CoveredTargets: coverageTargets},
				[]coverageCandidate{{id: finding, scan: report, place: ingestreport.FindingPlace{Asset: coverageTargets[0]}}})
			if err != nil {
				t.Fatal(err)
			}
			if got := asked(); got != c.asks {
				t.Errorf("comparing asked for addresses %d times, want %d", got, c.asks)
			}
			// The name has no known address: another zone or path keeps it open.
			if closes := len(same) == 1 && len(other) == 0; closes != (c.asks == 0) {
				t.Errorf("same %v, other %v, want it closed = %v", same, other, c.asks == 0)
			}

			log.reset()
			if err := repo.NoteAssumedPath(ctx, f.tenant, next, []shared.ID{finding}); err != nil {
				t.Fatal(err)
			}
			if got := asked(); got != c.asksToNote {
				t.Errorf("the note asked for addresses %d times, want %d", got, c.asksToNote)
			}
		})
	}
}
