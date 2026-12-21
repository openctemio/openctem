package integration

// Operating system readings become components (docs/architecture/
// asset-technologies.md, "Operating systems"), through the real ingest on a
// migrated database: a Nessus reading is the system and the kernel, in
// category operating_system, each one row whichever source saw it, linked
// to versioned software; a version-less hint link of an earlier scan is
// superseded and its "linux_kernel" row merged away; the software list
// marks both as vendor builds; nothing crosses tenants.

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	assettechapp "github.com/openctemio/openctem/server/internal/app/assettech"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/assettech"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const osReading = "Linux Kernel 5.14.0-570.22.1.el9_6.x86_64 on Rocky Linux release 9.6 (Blue Onyx)"

func nessusHost(addr string, withReading bool) ctis.Asset {
	a := ctis.Asset{ID: "h", Type: ctis.AssetTypeIPAddress, Value: addr,
		IdentityHints: &ctis.IdentityHints{OSCPE: "cpe:/o:linux:linux_kernel"}}
	if withReading {
		a.Technologies = []ctis.Technology{{Name: osReading, CPE: "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
			Categories: []string{"operating-system"}, Confidence: 100}}
	}
	return a
}

func TestOSReading_ComponentsMergedAndVendorBuilds(t *testing.T) {
	g := newTechRig(t)
	ctx := context.Background()
	const addr = "192.0.2.10"
	now := time.Now().UTC()

	// An earlier scan gave the OS CPE only: a version-less kernel link and
	// a row only that link keeps.
	g.send(g.tn, "nessus", now.Add(-48*time.Hour), "", nessusHost(addr, false))
	got := g.technologies(g.tn, addr)
	old, ok := got["linux kernel"]
	if !ok || old.InSet || old.Category != assettech.CategoryOperatingSystem || !old.Reported {
		t.Fatalf("hint-only kernel row = %+v (all: %v)", old, got)
	}

	// The full reading: two components, one row each, the hint row merged.
	g.send(g.tn, "nessus", now.Add(-time.Hour), "", nessusHost(addr, true))
	got = g.technologies(g.tn, addr)
	if len(got) != 2 {
		t.Fatalf("technologies = %v, want the system and the kernel only", keysOf(got))
	}
	sys, kern := got["rocky linux"], got["linux kernel"]
	if sys.Version != "9.6" || sys.Category != assettech.CategoryOperatingSystem || sys.ProductID.IsZero() || !sys.InSet {
		t.Errorf("system = %+v", sys)
	}
	if kern.Version != "5.14.0-570.22.1.el9_6" || kern.Category != assettech.CategoryOperatingSystem ||
		kern.ProductID.IsZero() || !kern.InSet || kern.Confidence != 100 || kern.Source != "nessus" {
		t.Errorf("kernel = %+v", kern)
	}
	if !kern.LastSeen.After(now.Add(-2 * time.Hour)) {
		t.Errorf("kernel last seen %v: the latest source's sighting counts", kern.LastSeen)
	}

	// Software: versioned, the version-less hint link superseded, both
	// vendor builds; the reading kept as evidence.
	links, err := postgres.NewSoftwareRepository(&postgres.DB{DB: g.r.db}).ListAssetLinks(ctx, g.tn.tenant, g.assetID(g.tn, addr))
	if err != nil {
		t.Fatal(err)
	}
	byProduct := map[string]int{}
	for _, l := range links {
		byProduct[l.Product]++
		switch l.Product {
		case "linux_kernel":
			if l.Version != "5.14.0" || l.Qualifier != "570.22.1.el9_6" {
				t.Errorf("kernel link = %+v", l)
			}
		case "rocky_linux":
			if l.Version != "9.6" {
				t.Errorf("system link = %+v", l)
			}
		}
		if l.Source != "os" || !l.VendorUpdates() || l.Evidence != osReading {
			t.Errorf("link %s: source %s vendor updates %v evidence %q", l.Product, l.Source, l.VendorUpdates(), l.Evidence)
		}
	}
	if byProduct["linux_kernel"] != 1 || byProduct["rocky_linux"] != 1 {
		t.Errorf("current links = %v, want one kernel and one system", byProduct)
	}

	// Another tenant's same address shares nothing.
	other := g.r.newTenant("nessus")
	g.send(other, "nessus", now.Add(-time.Hour), "", nessusHost(addr, false))
	if got := g.technologies(other, addr); len(got) != 1 || !got["linux kernel"].ProductID.IsZero() && got["linux kernel"].ProductID == kern.ProductID {
		t.Errorf("other tenant technologies = %v: a tenant's private product is its own", keysOf(got))
	}
	if got := g.technologies(g.tn, addr); len(got) != 2 {
		t.Errorf("first tenant changed by the other's report: %v", keysOf(got))
	}
}

// The software link backfill (version 2) splits a reading stored before
// ingest did: the row moves to Operating systems, the components become
// versioned software, the hint's version-less kernel link is superseded and
// its link-only row merges into the reading row. No link is removed (the
// version-less one stays in the version history); another tenant is
// untouched; a second run changes nothing.
func TestOSReading_BackfillSplitsStoredReadings(t *testing.T) {
	g := newTechRig(t)
	ctx := context.Background()
	const addr = "192.0.2.20"
	seen := time.Now().UTC().Add(-72 * time.Hour)

	// Before the change: the hint link and its row, plus the reading stored
	// as one technology in category other.
	g.send(g.tn, "nessus", seen, "", nessusHost(addr, false))
	other := g.r.newTenant("nessus")
	g.send(other, "nessus", seen, "", nessusHost(addr, false))
	insertReading := func(tn v2Tenant) {
		if _, err := g.r.db.ExecContext(ctx, `
			INSERT INTO asset_technologies (tenant_id, asset_id, name_key, name, category, confidence, source, first_seen, last_seen, cpe)
			VALUES ($1, $2, $3, $4, 'other', 100, 'nessus', $5, $5, 'cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*')`,
			tn.tenant.String(), g.assetID(tn, addr).String(), assettech.Key(osReading), osReading, seen); err != nil {
			t.Fatal(err)
		}
	}
	insertReading(g.tn)
	insertReading(other)

	db := &postgres.DB{DB: g.r.db}
	soft := postgres.NewSoftwareRepository(db)
	bf := assettechapp.NewSoftwareLinkBackfill(postgres.NewAssetTechnologyBackfillRepository(db), soft, nil, logger.NewNop())
	if _, err := bf.RunTenant(ctx, g.tn.tenant); err != nil {
		t.Fatal(err)
	}

	got := g.technologies(g.tn, addr)
	reading := got[assettech.Key(osReading)]
	if reading.Category != assettech.CategoryOperatingSystem || reading.ProductID.IsZero() {
		t.Errorf("stored reading = %+v", reading)
	}
	// The reading row (in the set, with the kernel CPE) stands for the
	// kernel; the hint's link-only row is merged into it; the system gets
	// its own row, reported through its link.
	if reading.Version != "5.14.0-570.22.1.el9_6" || !reading.Reported {
		t.Errorf("stored reading = %+v, want the kernel", reading)
	}
	if sys := got["rocky linux"]; sys.Version != "9.6" || sys.Category != assettech.CategoryOperatingSystem || !sys.Reported {
		t.Errorf("system row = %+v", sys)
	}
	if len(got) != 2 {
		t.Errorf("technologies = %v, want the reading and the system", keysOf(got))
	}
	links, err := soft.ListAssetLinks(ctx, g.tn.tenant, g.assetID(g.tn, addr))
	if err != nil {
		t.Fatal(err)
	}
	versions := map[string]string{}
	for _, l := range links {
		versions[l.Product] = l.Version
	}
	if versions["linux_kernel"] != "5.14.0" || versions["rocky_linux"] != "9.6" || len(versions) != 2 {
		t.Errorf("current links = %v", versions)
	}

	// Another tenant's rows are untouched by this tenant's run.
	if r := g.technologies(other, addr)[assettech.Key(osReading)]; r.Category != assettech.CategoryOther {
		t.Errorf("other tenant's reading changed: %+v", r)
	}

	// A second run of the same tenant changes nothing.
	if _, err := bf.RunTenant(ctx, g.tn.tenant); err != nil {
		t.Fatal(err)
	}
	again, err := soft.ListAssetLinks(ctx, g.tn.tenant, g.assetID(g.tn, addr))
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != len(links) {
		t.Errorf("second run: %d links, was %d", len(again), len(links))
	}
}

func keysOf(m map[string]assettech.Technology) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
