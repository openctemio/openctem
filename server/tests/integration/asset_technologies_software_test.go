package integration

// Asset technologies and the software that made findings
// (docs/architecture/asset-technologies.md, "Software and findings"),
// through the real ingest on a migrated database: a technology the probe
// no longer sees leaves and ends its software link (gone), a version
// change does not, a service banner's software becomes a technology, every
// open version-match finding on observed software has its product and
// version among the asset's technologies, the counts are the tenant's own,
// and nothing crosses tenants.

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/assettech"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// missingFindingTechnologies is the detector: the distinct (product,
// version) pairs of the asset's open, non-package version-match findings
// built on software still observed (a current link, not gone) that no
// technology of the asset names with that version.
const missingFindingTechnologies = `
	SELECT count(*) FROM (
		SELECT DISTINCT f.metadata->'version_match'->>'product_id' AS product_id,
		       f.metadata->'version_match'->>'version' AS version
		  FROM findings f
		  JOIN asset_software s ON s.tenant_id = f.tenant_id AND s.asset_id = f.asset_id
		       AND s.software_version_id = f.component_id AND s.source <> 'package'
		       AND s.superseded_at IS NULL AND s.gone_at IS NULL
		 WHERE f.tenant_id = $1 AND f.asset_id = $2 AND f.tool_name = 'version-match'
		   AND f.status IN ('new', 'confirmed', 'in_progress')
		   AND COALESCE(f.metadata->'version_match'->>'purl', '') = '') m
	 WHERE NOT EXISTS (SELECT 1 FROM asset_technologies t
	                    WHERE t.tenant_id = $1 AND t.asset_id = $2
	                      AND t.product_id::text = m.product_id AND t.version = m.version)`

// insertVersionMatchFinding writes the finding the matcher would build on
// the asset's current link of product (by its lower-case name).
func insertVersionMatchFinding(t *testing.T, g *setRig, tn v2Tenant, assetID shared.ID, product, cve string) {
	t.Helper()
	ctx := context.Background()
	var pid, vid, raw, name string
	if err := g.r.db.QueryRowContext(ctx, `
		SELECT s.product_id, s.software_version_id, v.raw, p.name
		  FROM asset_software s JOIN software_products p ON p.id = s.product_id
		  JOIN software_versions v ON v.id = s.software_version_id
		 WHERE s.tenant_id = $1 AND s.asset_id = $2 AND lower(p.name) = $3 AND s.superseded_at IS NULL`,
		tn.tenant.String(), assetID.String(), product).Scan(&pid, &vid, &raw, &name); err != nil {
		t.Fatalf("link of %s: %v", product, err)
	}
	if _, err := g.r.db.ExecContext(ctx, `
		INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, title, severity, fingerprint, status,
		                      component_id, rule_id, cve_id, metadata)
		VALUES (gen_random_uuid(), $1, $2, 'va', 'version-match', 'm', $3::text || ' in ' || $4::text || ' ' || $5::text, 'high',
		        gen_random_uuid()::text, 'new', $6::uuid, $3, $3,
		        jsonb_build_object('version_match', jsonb_build_object('product', $4::text, 'product_id', $7::text,
		                                                               'version', $5::text, 'version_id', $6::uuid::text)))`,
		tn.tenant.String(), assetID.String(), cve, name, raw, vid, pid); err != nil {
		t.Fatalf("insert finding: %v", err)
	}
}

// pageRead is an HTTP answer that read the asset's page, so the probe's
// technology list is the whole set.
func pageRead() *ctis.AssetTechnical {
	return &ctis.AssetTechnical{HTTP: &ctis.HTTPTechnical{StatusCode: 200}}
}

func TestAssetTechnologies_SoftwareFollowsTheProbe(t *testing.T) {
	g := newTechRig(t)
	ctx := context.Background()
	const name = "https://soft.tech.example.com"
	now := time.Now().UTC()
	probe := func(at time.Time, techs ...any) {
		t.Helper()
		g.send(g.tn, "httpx", at, "", ctis.Asset{ID: "d", Type: ctis.AssetTypeWebOrigin, Value: name,
			Technologies: techsOf(techs...), Technical: pageRead()})
	}
	repo := postgres.NewAssetTechnologyRepository(&postgres.DB{DB: g.r.db})
	phpOpen := func(id shared.ID, product shared.ID) int {
		t.Helper()
		counts, err := repo.OpenSoftwareFindings(ctx, g.tn.tenant, id, assettech.FindingViewer{})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range counts {
			if c.ProductID == product {
				return c.Open
			}
		}
		return -1
	}
	detector := func(id shared.ID) {
		t.Helper()
		var missing int
		if err := g.r.db.QueryRowContext(ctx, missingFindingTechnologies, g.tn.tenant.String(), id.String()).Scan(&missing); err != nil {
			t.Fatal(err)
		}
		if missing != 0 {
			t.Fatalf("%d finding products on current software are missing from the technologies", missing)
		}
	}
	goneAt := func(id shared.ID) sql.NullTime {
		t.Helper()
		var at sql.NullTime
		if err := g.r.db.QueryRowContext(ctx, `
			SELECT s.gone_at FROM asset_software s JOIN software_products p ON p.id = s.product_id
			 WHERE s.tenant_id = $1 AND s.asset_id = $2 AND lower(p.name) = 'php'`, g.tn.tenant.String(), id.String()).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}

	probe(now.Add(-2*time.Hour), "nginx", "PHP:7.4.33", "HSTS")
	id := g.assetID(g.tn, name)
	got := g.technologies(g.tn, name)
	php := got["php"]
	if php.ProductID.IsZero() || !php.InSet || php.Version != "7.4.33" {
		t.Fatalf("PHP is not linked to its software: %+v", php)
	}
	if !got["hsts"].ProductID.IsZero() {
		t.Fatalf("HSTS has no software but got a product: %+v", got["hsts"])
	}
	insertVersionMatchFinding(t, g, g.tn, id, "php", "CVE-2026-0001")
	insertVersionMatchFinding(t, g, g.tn, id, "php", "CVE-2026-0002")
	detector(id)
	if n := phpOpen(id, php.ProductID); n != 2 {
		t.Fatalf("open PHP findings = %d, want 2", n)
	}

	// The probe reads the asset again and PHP is not there: the technology
	// leaves, and the software it stood for is no longer observed (gone),
	// so the matcher makes nothing more of it and its findings lose their
	// basis on the next pass (queued).
	if _, err := g.r.db.ExecContext(ctx, `DELETE FROM vuln_match_queue WHERE tenant_id = $1`, g.tn.tenant.String()); err != nil {
		t.Fatal(err)
	}
	probe(now.Add(-time.Hour), "nginx")
	got = g.technologies(g.tn, name)
	if _, ok := got["php"]; ok {
		t.Fatalf("PHP stays after the probe no longer saw it: %+v", got["php"])
	}
	if at := goneAt(id); !at.Valid || at.Time.Sub(now.Add(-time.Hour)).Abs() > time.Second {
		t.Fatalf("PHP link not ended at the observation: %+v", at)
	}
	var queued bool
	if err := g.r.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM vuln_match_queue WHERE tenant_id = $1)`,
		g.tn.tenant.String()).Scan(&queued); err != nil || !queued {
		t.Fatalf("the matcher was not queued: %v %v", queued, err)
	}
	if n := phpOpen(id, php.ProductID); n != -1 {
		t.Fatalf("gone software still counts findings: %d", n)
	}
	detector(id)

	// The probe sees PHP again: the link is current again, one row.
	probe(now.Add(-30*time.Minute), "nginx", "PHP:7.4.33")
	got = g.technologies(g.tn, name)
	if p := got["php"]; !p.InSet || p.Version != "7.4.33" || p.ProductID != php.ProductID || len(got) != 2 {
		t.Fatalf("PHP back: %+v", got)
	}
	if at := goneAt(id); at.Valid {
		t.Fatalf("PHP link still gone after a sighting: %v", at)
	}
	if n := phpOpen(id, php.ProductID); n != 2 {
		t.Fatalf("open PHP findings after the sighting = %d, want 2", n)
	}
	detector(id)
}

// A probe that did not read the page (an error answer, a block page) says
// nothing about what is no longer there: the software stays observed. The
// next page it does read without it ends the link.
func TestAssetTechnologies_UnreadPageKeepsSoftware(t *testing.T) {
	g := newTechRig(t)
	ctx := context.Background()
	const name = "https://unread.tech.example.com"
	now := time.Now().UTC()
	probe := func(at time.Time, status int, title string, techs ...any) {
		t.Helper()
		g.send(g.tn, "httpx", at, "", ctis.Asset{ID: "d", Type: ctis.AssetTypeWebOrigin, Value: name,
			Technologies: techsOf(techs...),
			Technical:    &ctis.AssetTechnical{HTTP: &ctis.HTTPTechnical{StatusCode: status, Title: title}}})
	}
	count := func(query string) int {
		t.Helper()
		var n int
		if err := g.r.db.QueryRowContext(ctx, query, g.tn.tenant.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	const gone = `SELECT count(*) FROM asset_software WHERE tenant_id = $1 AND gone_at IS NOT NULL`
	const queued = `SELECT count(*) FROM vuln_match_queue WHERE tenant_id = $1`

	probe(now.Add(-4*time.Hour), 200, "Home", "nginx", "PHP:7.4.33")
	if _, err := g.r.db.ExecContext(ctx, `DELETE FROM vuln_match_queue WHERE tenant_id = $1`, g.tn.tenant.String()); err != nil {
		t.Fatal(err)
	}
	probe(now.Add(-3*time.Hour), 404, "Not Found", "nginx")
	probe(now.Add(-2*time.Hour), 200, "Pardon Our Interruption", "nginx")
	if n := count(gone); n != 0 {
		t.Fatalf("%d links ended by a page that was never read", n)
	}
	if n := count(queued); n != 0 {
		t.Fatalf("the matcher was queued (%d) by a page that was never read", n)
	}
	if p := g.technologies(g.tn, name)["php"]; !p.InSet || p.Version != "7.4.33" {
		t.Fatalf("PHP left: %+v", p)
	}

	probe(now.Add(-time.Hour), 200, "Home", "nginx")
	if n := count(gone); n != 1 {
		t.Fatalf("gone links after a clean read = %d, want 1", n)
	}
}

// A version change keeps the old link for the matcher to supersede (closed
// as fixed by the upgrade), never ends it as gone.
func TestAssetTechnologies_VersionChangeIsNotGone(t *testing.T) {
	g := newTechRig(t)
	const name = "https://upgrade.tech.example.com"
	now := time.Now().UTC()
	g.send(g.tn, "httpx", now.Add(-2*time.Hour), "", ctis.Asset{ID: "d", Type: ctis.AssetTypeWebOrigin, Value: name,
		Technologies: techsOf("PHP:7.4.33"), Technical: pageRead()})
	g.send(g.tn, "httpx", now.Add(-time.Hour), "", ctis.Asset{ID: "d", Type: ctis.AssetTypeWebOrigin, Value: name,
		Technologies: techsOf("PHP:8.3.1"), Technical: pageRead()})
	var gone int
	if err := g.r.db.QueryRowContext(context.Background(), `SELECT count(*) FROM asset_software WHERE tenant_id = $1 AND asset_id = $2 AND gone_at IS NOT NULL`,
		g.tn.tenant.String(), g.assetID(g.tn, name).String()).Scan(&gone); err != nil {
		t.Fatal(err)
	}
	if gone != 0 {
		t.Fatalf("%d links ended on a version change", gone)
	}
	if got := g.technologies(g.tn, name); got["php"].Version != "8.3.1" {
		t.Fatalf("technology version: %+v", got["php"])
	}
}

// A service banner's software is a technology of the asset too, marked as
// coming from the software (no probe set shows it).
func TestAssetTechnologies_ServiceBannerSoftware(t *testing.T) {
	g := newTechRig(t)
	const name = "https://banner.tech.example.com"
	g.send(g.tn, "httpx", time.Now().UTC().Add(-time.Minute), "", ctis.Asset{ID: "d", Type: ctis.AssetTypeWebOrigin, Value: name,
		Technologies: techsOf("HSTS"),
		Technical:    &ctis.AssetTechnical{HTTP: &ctis.HTTPTechnical{WebServer: "Apache/2.4.41 (Ubuntu)"}}})
	got := g.technologies(g.tn, name)
	var apache *assettech.Technology
	for _, tech := range got {
		if !tech.ProductID.IsZero() {
			tc := tech
			apache = &tc
		}
	}
	if apache == nil || apache.InSet || apache.Version != "2.4.41" || apache.Source != "software:service" ||
		apache.Category != assettech.CategoryWebServer {
		t.Fatalf("the banner's web server is not a technology: %+v", got)
	}
	if !got["hsts"].InSet {
		t.Fatalf("the probe's own technology lost its set flag: %+v", got["hsts"])
	}
}

// Tenant B can neither read tenant A's software-backed technologies nor
// their finding counts, and tenant A's sync never touches tenant B.
func TestAssetTechnologies_SoftwareTenantIsolation(t *testing.T) {
	g := newTechRig(t)
	ctx := context.Background()
	other := g.r.newTenant("httpx")
	const name = "https://iso-soft.tech.example.com"
	at := time.Now().UTC().Add(-time.Hour)
	g.send(g.tn, "httpx", at, "", ctis.Asset{ID: "d", Type: ctis.AssetTypeWebOrigin, Value: name, Technologies: techsOf("PHP:7.4.33")})
	g.send(other, "httpx", at, "", ctis.Asset{ID: "d", Type: ctis.AssetTypeWebOrigin, Value: name, Technologies: techsOf("PHP:8.2.1")})
	idA, idB := g.assetID(g.tn, name), g.assetID(other, name)
	insertVersionMatchFinding(t, g, g.tn, idA, "php", "CVE-2026-0003")

	repo := postgres.NewAssetTechnologyRepository(&postgres.DB{DB: g.r.db})
	if counts, err := repo.OpenSoftwareFindings(ctx, other.tenant, idA, assettech.FindingViewer{}); err != nil || len(counts) != 0 {
		t.Fatalf("tenant B reads tenant A's finding counts: %+v %v", counts, err)
	}
	if list, err := repo.ListByAsset(ctx, other.tenant, idA); err != nil || len(list) != 0 {
		t.Fatalf("tenant B reads tenant A's technologies: %+v %v", list, err)
	}
	// Tenant B naming tenant A's asset in a sync changes nothing of A's.
	if err := postgres.SyncSoftwareTechnologies(ctx, g.r.db, other.tenant, []shared.ID{idA}); err != nil {
		t.Fatal(err)
	}
	if got := g.technologies(g.tn, name); got["php"].Version != "7.4.33" || got["php"].ProductID.IsZero() {
		t.Fatalf("tenant A's technology changed: %+v", got)
	}
	if got := g.technologies(other, name); got["php"].Version != "8.2.1" {
		t.Fatalf("tenant B's technology changed: %+v", got)
	}
	// Tenant B's own counts do not include tenant A's finding.
	counts, err := repo.OpenSoftwareFindings(ctx, other.tenant, idB, assettech.FindingViewer{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range counts {
		if c.Open != 0 {
			t.Fatalf("tenant B counts a finding it does not have: %+v", c)
		}
	}
}
