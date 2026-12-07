package main

// Writes the catalog and intel tables (see catalog_spec.go). Every statement
// is idempotent (ON CONFLICT DO NOTHING or a NOT EXISTS guard), so a rerun
// adds nothing, and rows of the real feeds are never changed. The seed
// connects as the database owner; the rows are platform-wide public facts,
// not tenant data, so no tenant filter applies, and the only tenant rows it
// writes (alerts, one organization-owned definition) go to the synthetic
// tenant that the guard has already checked.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/advisory"
	"github.com/openctemio/openctem/server/pkg/domain/bountyprogram"
	"github.com/openctemio/openctem/server/pkg/releasefeed"
)

// catalogTables are the catalog and intel tables the coverage report tracks:
// the vulnerability catalog, its feeds and their bookkeeping.
var catalogTables = []string{
	"advisory_card_products", "advisory_card_revisions", "advisory_card_stream", "advisory_card_vulns", "advisory_cards",
	"attack_technique_mitigations", "content_catalog_trust", "content_revocations", "cve_feed_products", "cve_records",
	"definition_taxonomy", "epss_percentile_curve", "epss_score_history", "epss_scores", "feed_checkpoints",
	"feed_relay_files", "feed_relay_rounds", "kev_catalog", "program_feed_sources", "program_feed_state",
	"public_programs", "software_product_merges", "software_version_vulns", "taxonomy_entries", "technique_applicability",
	"threat_intel_sync_status", "version_check_state", "vuln_event_cursors", "vuln_event_state", "vuln_events",
	"vuln_id_aliases", "vuln_match_state", "vulnerability_affected",
}

const (
	zeroScope  = "00000000-0000-0000-0000-000000000000"
	catProduct = "Seedfull Catalog Product"
	catVendorN = 8 // distinct CPE vendors of the generated products
	catProdN   = 16
)

// Catalog writes the catalog and intel rows.
type Catalog struct {
	DB       *sql.DB
	Now      time.Time
	TenantID string // the synthetic tenant that owns alerts and one definition
	Log      func(format string, args ...any)

	Inserted map[string]int64
	seq      int64
}

func (c *Catalog) logf(f string, a ...any) {
	if c.Log != nil {
		c.Log(f, a...)
	}
}

func (c *Catalog) exec(ctx context.Context, table, q string, args ...any) error {
	res, err := c.DB.ExecContext(ctx, q, args...)
	if err != nil {
		return fmt.Errorf("%s: %w", table, err)
	}
	if n, e := res.RowsAffected(); e == nil {
		c.Inserted[table] += n
	}
	return nil
}

// Run writes every section; a failing section is reported and the rest still run.
func (c *Catalog) Run(ctx context.Context) error {
	c.Inserted = map[string]int64{}
	c.Now = c.Now.UTC().Truncate(time.Hour)
	if err := c.DB.QueryRowContext(ctx, `SELECT COALESCE((SELECT applied_sequence FROM feed_checkpoints WHERE feed = 'vulnfeed'), 1)`).Scan(&c.seq); err != nil {
		return err
	}
	if c.seq < 1 {
		c.seq = 1
	}
	ids, err := c.cveIDs(ctx)
	if err != nil {
		return err
	}
	specs := make([]cveSpec, 0, len(ids))
	for _, id := range ids {
		specs = append(specs, buildCVE(id, c.Now, c.seq))
	}
	var errs []error
	for _, s := range []struct {
		name string
		run  func() error
	}{
		{"cve", func() error { return c.writeCVEs(ctx, specs) }},
		{"products", func() error { return c.writeProducts(ctx) }},
		{"affected", func() error { return c.writeAffected(ctx, specs) }},
		{"events", func() error { return c.writeEvents(ctx, specs) }},
		{"taxonomy", func() error { return c.writeTaxonomy(ctx) }},
		{"definitions", func() error { return c.enrichDefinitions(ctx) }},
		{"cards", func() error { return c.writeCards(ctx, specs) }},
		{"alerts", func() error { return c.writeAlerts(ctx, specs) }},
		{"feeds", func() error { return c.writeFeedState(ctx) }},
		{"programs", func() error { return c.writePrograms(ctx) }},
		{"relay", func() error { return c.writeRelay(ctx) }},
	} {
		if err := s.run(); err != nil {
			c.logf("catalog %s: %v", s.name, err)
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// cveIDs are the reserved ids: the generated block, and every reserved id a
// finding or a catalog entry already names (the API steps' findings).
func (c *Catalog) cveIDs(ctx context.Context) ([]string, error) {
	seen := map[string]bool{}
	out := catalogBlockIDs()
	for _, id := range out {
		seen[id] = true
	}
	rows, err := c.DB.QueryContext(ctx, `
		SELECT cve_id FROM findings WHERE cve_id LIKE 'CVE-2099-%' GROUP BY cve_id
		UNION SELECT cve_id FROM vulnerabilities WHERE tenant_id IS NULL AND cve_id LIKE 'CVE-2099-%'
		ORDER BY 1 LIMIT 2000`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		if isReservedCVE(id) && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, rows.Err()
}

func (c *Catalog) writeCVEs(ctx context.Context, specs []cveSpec) error {
	for i := range specs {
		s := &specs[i]
		if err := c.exec(ctx, "cve_records", `
			INSERT INTO cve_records (cve_id, status, published_at, last_modified_at, description, cvss_score, cvss_version, cvss_vector, severity, cwes, synced_at, feed_sequence)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT (cve_id) DO NOTHING`,
			s.ID, s.Status, s.Published, s.Modified, s.Description, s.CVSS, s.CVSSVersion, s.Vector, s.Severity, pq.Array(s.CWEs), s.Synced, s.Sequence); err != nil {
			return err
		}
		if k := s.KEV; k != nil {
			if err := c.exec(ctx, "kev_catalog", `
				INSERT INTO kev_catalog (cve_id, vendor_project, product, vulnerability_name, short_description, date_added, due_date, known_ransomware_campaign_use, notes, cwes)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT (cve_id) DO NOTHING`,
				s.ID, k.Vendor, k.Product, k.Name, k.Description, k.Added, k.Due, k.Ransomware, k.Notes, pq.Array(k.CWEs)); err != nil {
				return err
			}
		}
		if err := c.exec(ctx, "epss_scores", `
			INSERT INTO epss_scores (cve_id, epss_score, model_version) VALUES ($1,$2,$3) ON CONFLICT (cve_id) DO NOTHING`,
			s.ID, s.EPSS, s.EPSSModel); err != nil {
			return err
		}
		for _, h := range s.History {
			if err := c.exec(ctx, "epss_score_history", `
				INSERT INTO epss_score_history (cve_id, score_date, epss_score, percentile) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
				s.ID, h.Date, h.Score, h.Percentile); err != nil {
				return err
			}
		}
		for _, a := range s.Aliases {
			if err := c.exec(ctx, "vuln_id_aliases", `
				INSERT INTO vuln_id_aliases (alias_id, cve_id, source, version) VALUES ($1,$2,$3,$4) ON CONFLICT (alias_id) DO NOTHING`,
				a.ID, s.ID, a.Source, a.Version); err != nil {
				return err
			}
		}
	}
	// The percentile curve is one shared scale: write it only on a database
	// that has none, never mixed into a real one.
	if err := c.exec(ctx, "epss_percentile_curve", `
		INSERT INTO epss_percentile_curve (score, percentile)
		SELECT s / 20.0, LEAST(1, s / 20.0 * 0.9 + 0.1 * (s / 20.0) ^ 2) FROM generate_series(0, 20) s
		WHERE NOT EXISTS (SELECT 1 FROM epss_percentile_curve)`); err != nil {
		return err
	}
	for _, q := range []string{
		`INSERT INTO vuln_event_cursors (name, at, key, position) SELECT n, $1, 'seedfull', 0 FROM unnest(ARRAY['corpus','kev','epss','planner']) n ON CONFLICT (name) DO NOTHING`,
		`INSERT INTO vuln_match_state (name, at) SELECT n, $1 FROM unnest(ARRAY['feed_cursor','last_sweep']) n ON CONFLICT (name) DO NOTHING`,
	} {
		tbl := "vuln_match_state"
		if strings.Contains(q, "vuln_event_cursors") {
			tbl = "vuln_event_cursors"
		}
		if err := c.exec(ctx, tbl, q, c.Now.Add(-24*time.Hour)); err != nil {
			return err
		}
	}
	return nil
}

// productSpec is one generated catalog product.
type productSpec struct {
	Part, Vendor, Name            string
	CPEVendor, CPEProduct         *string
	PURLType, PURLNS, PURLName    *string
	Source, Description, Homepage string
	Key                           string // cve_feed_products.product_key
}

func buildProduct(i int) productSpec {
	p := productSpec{Part: "a", Source: []string{"curated", srcNVD, srcOSV}[i%3]}
	switch {
	case i%8 == 7:
		p.Part = "h"
	case i%5 == 4:
		p.Part = "o"
	}
	p.Vendor = fmt.Sprintf("Example Vendor %d", i%catVendorN)
	p.Name = fmt.Sprintf("%s %02d", catProduct, i)
	p.Description = fmt.Sprintf("Synthetic catalog product %d for the vulnerability pages (example.com).", i)
	p.Homepage = fmt.Sprintf("https://www.example.com/products/%02d", i)
	switch i {
	case 0: // maximum widths
		p.Vendor = Truncate(MaxText(128), 128)
		p.Description = MaxText(2000)
		p.Homepage = "https://www.example.com/" + strings.Repeat("p", 512-len("https://www.example.com/"))
	case 1:
		p.Vendor, p.Description = EdgeText(0, 128), EdgeText(2, 2000)
	}
	if i%4 == 3 { // identified by package URL only
		t := []string{"npm", "pypi", "maven", "golang"}[(i/4)%4]
		p.PURLType, p.PURLNS, p.PURLName = ptr(t), ptr("@seedfull-example"), ptr(fmt.Sprintf("catalog-lib-%02d", i))
		p.Key = fmt.Sprintf("pkg:%s/@seedfull-example/catalog-lib-%02d", t, i)
		return p
	}
	cv, cp := fmt.Sprintf("seedfull-vendor-%d", i%catVendorN), fmt.Sprintf("catalog-product-%02d", i)
	p.CPEVendor, p.CPEProduct = &cv, &cp
	p.Key = p.Part + ":" + cv + ":" + cp
	if i%2 == 0 { // some also carry a package URL
		p.PURLType, p.PURLNS, p.PURLName = ptr("generic"), ptr(""), ptr(cp)
	}
	return p
}

func (c *Catalog) writeProducts(ctx context.Context) error {
	for i := 0; i < catProdN; i++ {
		p := buildProduct(i)
		if err := c.exec(ctx, "software_products", `
			INSERT INTO software_products (part, vendor, name, cpe_vendor, cpe_product, purl_type, purl_namespace, purl_name, source, description, homepage)
			SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11
			WHERE NOT EXISTS (SELECT 1 FROM software_products WHERE tenant_id IS NULL AND name = $3)
			ON CONFLICT DO NOTHING`,
			p.Part, p.Vendor, p.Name, p.CPEVendor, p.CPEProduct, p.PURLType, p.PURLNS, p.PURLName, p.Source, p.Description, p.Homepage); err != nil {
			return err
		}
		if err := c.exec(ctx, "cve_feed_products", `
			INSERT INTO cve_feed_products (product_key, product_id, feed_sequence)
			SELECT $1, id, $3 FROM software_products WHERE tenant_id IS NULL AND name = $2 ON CONFLICT (product_key) DO NOTHING`,
			p.Key, p.Name, c.seq); err != nil {
			return err
		}
		for v := 0; v < 3; v++ {
			raw, qual, ed := fmt.Sprintf("1.%d.0", v+i%4), "", ""
			if v == 2 {
				raw, qual, ed = fmt.Sprintf("2.%d.0-rc1", i%4), "rc1", "enterprise"
			}
			if err := c.exec(ctx, "software_versions", `
				INSERT INTO software_versions (product_id, raw, normalized, scheme, qualifier, edition)
				SELECT id, $2, $2, 'semver', $3, $4 FROM software_products WHERE tenant_id IS NULL AND name = $1
				ON CONFLICT DO NOTHING`, p.Name, raw, qual, ed); err != nil {
				return err
			}
		}
	}
	return nil
}

var affectedSchemes = []string{"generic", "semver", "pep440", "maven", "npm", "go", "deb", "rpm", "apk"}

// affectedRow is one vulnerability_affected range.
type affectedRow struct {
	CVE, Scheme, Source, Edition, Target, RangeKey string
	Exact, Start, End                              *string
	StartIncl, EndIncl                             bool
	ProductIdx                                     int
	CondIdx                                        int // -1: none
}

func buildAffected(s cveSpec, which int) affectedRow {
	n := s.N + which*7
	a := affectedRow{CVE: s.ID, Scheme: affectedSchemes[n%len(affectedSchemes)], Source: []string{srcNVD, srcOSV, "cve5"}[n%3],
		ProductIdx: (s.N + which*5) % catProdN, CondIdx: -1}
	a.RangeKey = fmt.Sprintf("%s#%016x", s.ID, uint64(hash32(s.ID, fmt.Sprint(which)))<<32|uint64(hash32("rk", s.ID, fmt.Sprint(which))))
	switch n % 4 {
	case 0:
		a.Exact = ptr(fmt.Sprintf("1.%d.0", n%4))
	case 1:
		a.Start, a.End, a.StartIncl = ptr("1.0.0"), ptr("1.9.9"), true
	case 2:
		a.Start, a.StartIncl = ptr("1.1.0"), false // open-ended: every later version
	default:
		a.End, a.EndIncl = ptr("2.5.0"), true // every version up to this one
	}
	if n%6 == 1 {
		a.Edition = "enterprise"
	}
	if n%8 == 2 {
		a.Target = "linux_x64"
	}
	if s.N%catalogCVECount == 30 { // longest version strings (64)
		a.Exact, a.Start, a.End = nil, ptr(strings.Repeat("9", 64)), ptr(strings.Repeat("9", 63)+"a")
		a.Edition, a.Target = strings.Repeat("e", 64), strings.Repeat("t", 64)
	}
	if n%5 == 0 {
		a.CondIdx = (a.ProductIdx + 3) % catProdN
	}
	return a
}

func (c *Catalog) writeAffected(ctx context.Context, specs []cveSpec) error {
	for _, s := range specs {
		if s.Status == cveRejected {
			continue
		}
		for which := 0; which < 1+s.N%2; which++ {
			a := buildAffected(s, which)
			cond := sql.NullString{}
			if a.CondIdx >= 0 {
				cond = sql.NullString{String: fmt.Sprintf("%s %02d", catProduct, a.CondIdx), Valid: true}
			}
			if err := c.exec(ctx, "vulnerability_affected", `
				INSERT INTO vulnerability_affected (cve_id, product_id, scheme, exact_version, v_start, v_start_incl, v_end, v_end_incl, edition, target, condition_product_id, source, feed_sequence, range_key)
				SELECT $1, p.id, $2, $3, $4, $5, $6, $7, $8, $9, (SELECT id FROM software_products WHERE tenant_id IS NULL AND name = $10), $11, $12, $13
				FROM software_products p WHERE p.tenant_id IS NULL AND p.name = $14
				ON CONFLICT (range_key) WHERE range_key IS NOT NULL DO NOTHING`,
				a.CVE, a.Scheme, a.Exact, a.Start, a.StartIncl, a.End, a.EndIncl, a.Edition, a.Target, cond, a.Source, s.Sequence, a.RangeKey,
				fmt.Sprintf("%s %02d", catProduct, a.ProductIdx)); err != nil {
				return err
			}
		}
	}
	// A catalog version x CVE row for every global version of the product a range names.
	if err := c.exec(ctx, "software_version_vulns", `
		INSERT INTO software_version_vulns (software_version_id, cve_id, affected_id, range_text, all_versions, adjustment, reasons, condition_product_id)
		SELECT DISTINCT ON (v.id, a.cve_id) v.id, a.cve_id, a.id,
		       left(trim(concat_ws(' ',
		           CASE WHEN a.exact_version IS NOT NULL THEN '= ' || a.exact_version END,
		           CASE WHEN a.v_start IS NOT NULL THEN CASE WHEN a.v_start_incl THEN '>= ' ELSE '> ' END || a.v_start END,
		           CASE WHEN a.v_end IS NOT NULL THEN CASE WHEN a.v_end_incl THEN '<= ' ELSE '< ' END || a.v_end END)), 200),
		       (a.id % 7 = 0), (-((a.id % 4) * 10))::smallint,
		       CASE WHEN a.condition_product_id IS NOT NULL THEN ARRAY['range','condition'] ELSE ARRAY['range'] END,
		       a.condition_product_id
		FROM vulnerability_affected a
		JOIN software_versions v ON v.product_id = a.product_id AND v.tenant_id IS NULL
		WHERE a.cve_id LIKE 'CVE-2099-%' AND a.product_id IN (SELECT id FROM software_products WHERE tenant_id IS NULL AND name LIKE $1)
		ORDER BY v.id, a.cve_id, a.id
		ON CONFLICT DO NOTHING`, catProduct+"%"); err != nil {
		return err
	}
	// The synthetic tenant runs some of these versions: the exposures join them.
	cols, err := queryStrings(ctx, c.DB, `SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'asset_software' AND column_name <> 'id' AND is_generated = 'NEVER' ORDER BY ordinal_position`)
	if err != nil || len(cols) == 0 || c.TenantID == "" {
		return err
	}
	sel := make([]string, len(cols))
	for i, col := range cols {
		switch col {
		case "product_id":
			sel[i] = "m.product_id"
		case "software_version_id":
			sel[i] = "m.id"
		default:
			sel[i] = "s." + quoteIdent(col)
		}
	}
	quoted := make([]string, len(cols))
	for i, col := range cols {
		quoted[i] = quoteIdent(col)
	}
	//nolint:gosec // G201: identifiers come from the catalog and are quoted; values are bind arguments
	q := fmt.Sprintf(`
		INSERT INTO asset_software (%s)
		SELECT %s FROM (SELECT *, row_number() OVER (ORDER BY id) rn FROM asset_software WHERE tenant_id = $1 LIMIT 12) s
		JOIN (SELECT v.id, v.product_id, row_number() OVER (ORDER BY v.id) rn FROM software_versions v
		      WHERE v.tenant_id IS NULL AND v.id IN (SELECT software_version_id FROM software_version_vulns WHERE cve_id LIKE 'CVE-2099-%%')) m
		  ON m.rn = s.rn
		ON CONFLICT DO NOTHING`, strings.Join(quoted, ", "), strings.Join(sel, ", "))
	if err := c.exec(ctx, "asset_software", q, c.TenantID); err != nil {
		c.logf("catalog asset_software clone skipped: %v", err) // the exposure join is a bonus
	}
	return nil
}

func (c *Catalog) writeEvents(ctx context.Context, specs []cveSpec) error {
	for _, s := range specs {
		kinds := []string{wordPublished}
		if s.KEV != nil {
			kinds = append(kinds, "kev_added")
		}
		if s.EPSS >= 0.5 {
			kinds = append(kinds, "epss_crossed")
		}
		switch s.N % 6 {
		case 1:
			kinds = append(kinds, "severity_up")
		case 2:
			kinds = append(kinds, "ranges_added")
		case 3:
			kinds = append(kinds, "ranges_widened")
		}
		if s.Status == cveRejected {
			kinds = append(kinds, "rejected")
		}
		for j, kind := range kinds {
			detail := map[string]any{"cve": s.ID, "kind": kind}
			switch kind {
			case "epss_crossed":
				detail["band"], detail["score"] = 2, s.EPSS
			case "severity_up":
				detail["from"], detail["to"] = critMedium, critHigh
			}
			if s.N%catalogCVECount == 30 {
				detail["note"] = Truncate(MaxText(1800), 1800) // near the 2048-byte cap
			}
			b, _ := json.Marshal(detail)
			at := s.Synced.Add(-time.Duration(len(kinds)-j) * time.Hour)
			if err := c.exec(ctx, "vuln_events", `
				INSERT INTO vuln_events (vuln_id, kind, at, source_at, feed_sequence, detail)
				SELECT $1::text, $2::text, $3, $4, $5, $6::jsonb
				WHERE NOT EXISTS (SELECT 1 FROM vuln_events WHERE vuln_id = $1 AND kind = $2)`,
				s.ID, kind, at, s.Published, s.Sequence, string(b)); err != nil {
				return err
			}
		}
		band := 0
		switch {
		case s.EPSS >= 0.5:
			band = 2
		case s.EPSS >= 0.1:
			band = 1
		}
		sev := ""
		if s.Severity != nil {
			sev = *s.Severity
		}
		if err := c.exec(ctx, "vuln_event_state", `
			INSERT INTO vuln_event_state (vuln_id, status, severity, cvss_score, product_ids, range_count, in_kev, epss_band)
			VALUES ($1,$2,$3,$4,
			  COALESCE((SELECT array_agg(DISTINCT product_id) FROM vulnerability_affected WHERE cve_id = $1), '{}'),
			  (SELECT count(*) FROM vulnerability_affected WHERE cve_id = $1), $5, $6)
			ON CONFLICT (vuln_id) DO NOTHING`, s.ID, s.Status, sev, s.CVSS, s.KEV != nil, band); err != nil {
			return err
		}
	}
	return nil
}

type taxEntry struct {
	NS, ID, Parent string
	Title          *string
}

func taxonomyEntries() []taxEntry {
	out := make([]taxEntry, 0, len(cweIDs)+16)
	cwe := map[string]string{cweXSS: "Cross-site Scripting", "CWE-89": "SQL Injection", cweInput: "Improper Input Validation", "CWE-22": "Path Traversal",
		"CWE-78": "OS Command Injection", "CWE-119": "Memory Buffer Bounds", "CWE-125": "Out-of-bounds Read", "CWE-287": "Improper Authentication",
		"CWE-352": "Cross-Site Request Forgery", "CWE-416": "Use After Free", "CWE-434": "Unrestricted File Upload", "CWE-502": "Deserialization of Untrusted Data",
		"CWE-787": "Out-of-bounds Write", "CWE-918": "Server-Side Request Forgery"}
	for _, id := range cweIDs {
		e := taxEntry{NS: "CWE", ID: id}
		if t, ok := cwe[id]; ok {
			e.Title = ptr(t)
		}
		if id != cweInput && id != "NVD-CWE-Other" && id != "NVD-CWE-noinfo" {
			e.Parent = cweInput
		}
		out = append(out, e)
	}
	for i, t := range []string{"Accessing Functionality Not Properly Constrained", "SQL Injection", "Command Injection", "Cross Site Scripting"} {
		out = append(out, taxEntry{NS: "CAPEC", ID: fmt.Sprintf("CAPEC-%d", 1+i*21), Title: ptr(t)})
	}
	for i, t := range []string{"Broken Access Control", "Cryptographic Failures", "Injection", "Insecure Design"} {
		out = append(out, taxEntry{NS: "OWASP:2021", ID: fmt.Sprintf("A%02d", i+1), Title: ptr(t)})
	}
	out = append(out,
		taxEntry{NS: "ATTACK", ID: attackExploit, Title: ptr("Exploit Public-Facing Application")},
		taxEntry{NS: "ATTACK", ID: "T1190.001", Parent: attackExploit},                        // title is nullable
		taxEntry{NS: "SEEDFULL_EDGE", ID: strings.Repeat("x", 200), Title: ptr(MaxText(500))}, // widest id and title
	)
	return out
}

func (c *Catalog) writeTaxonomy(ctx context.Context) error {
	for _, e := range taxonomyEntries() {
		var parent *string
		if e.Parent != "" {
			parent = ptr(e.Parent)
		}
		if err := c.exec(ctx, "taxonomy_entries", `
			INSERT INTO taxonomy_entries (namespace, external_id, title, parent_id) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
			e.NS, e.ID, e.Title, parent); err != nil {
			return err
		}
	}
	return nil
}

// enrichDefinitions fills the bare catalog entries the findings created
// (CVE-2099-* rows with no text) from the CVE records, links them to the
// taxonomy, and adds one organization-owned definition with its own links.
func (c *Catalog) enrichDefinitions(ctx context.Context) error {
	// Entries for the generated block (the findings create the others).
	if err := c.exec(ctx, "vulnerabilities", `
		INSERT INTO vulnerabilities (cve_id, namespace, external_id, title, severity, status, kind, lifecycle, origin, scope_tenant_id)
		SELECT r.cve_id, 'CVE', r.cve_id, r.cve_id, 'unknown', 'open', 'vulnerability', 'published', 'nvd', $1::uuid
		FROM cve_records r WHERE r.cve_id LIKE 'CVE-2099-4%' ON CONFLICT DO NOTHING`, zeroScope); err != nil {
		return err
	}
	if err := c.exec(ctx, "vulnerabilities", `
		UPDATE vulnerabilities v SET
		  title = left(COALESCE(k.vulnerability_name, 'Synthetic weakness ' || v.cve_id), 500),
		  description = r.description,
		  severity = COALESCE(r.severity, 'unknown'),
		  cvss_score = r.cvss_score, cvss_vector = r.cvss_vector, cvss_version = r.cvss_version,
		  epss_score = e.epss_score,
		  epss_percentile = (SELECT h.percentile FROM epss_score_history h WHERE h.cve_id = v.cve_id ORDER BY h.score_date DESC LIMIT 1),
		  cisa_kev_date_added = k.date_added::timestamptz, cisa_kev_due_date = k.due_date::timestamptz,
		  cisa_kev_ransomware_use = k.known_ransomware_campaign_use, cisa_kev_notes = k.notes,
		  exploit_available = (k.cve_id IS NOT NULL OR COALESCE(e.epss_score, 0) >= 0.5),
		  exploit_maturity = CASE WHEN k.cve_id IS NOT NULL THEN 'weaponized' WHEN COALESCE(e.epss_score, 0) >= 0.5 THEN 'poc' ELSE 'none' END,
		  reference_urls = jsonb_build_array(jsonb_build_object('type', 'advisory', 'url', 'https://www.example.com/advisories/' || v.cve_id),
		                                     jsonb_build_object('type', 'patch', 'url', 'https://www.example.org/patches/' || v.cve_id)),
		  affected_versions = jsonb_build_array(jsonb_build_object('ecosystem', 'generic', 'package', 'example-product', 'introduced', '1.0.0', 'fixed', '2.4.9')),
		  fixed_versions = ARRAY['2.4.9', '2.5.2'],
		  remediation = 'Upgrade example-product to 2.4.9 or later, or apply the vendor workaround.',
		  aliases = COALESCE((SELECT array_agg(a.alias_id) FROM vuln_id_aliases a WHERE a.cve_id = v.cve_id), '{}'),
		  published_at = r.published_at, modified_at = r.last_modified_at,
		  lifecycle = CASE WHEN r.status = 'Rejected' THEN 'rejected' ELSE v.lifecycle END,
		  origin = CASE WHEN k.cve_id IS NOT NULL THEN 'kev' ELSE 'nvd' END,
		  updated_at = now()
		FROM cve_records r
		LEFT JOIN kev_catalog k ON k.cve_id = r.cve_id
		LEFT JOIN epss_scores e ON e.cve_id = r.cve_id
		WHERE v.tenant_id IS NULL AND v.cve_id = r.cve_id AND v.cve_id LIKE 'CVE-2099-%' AND COALESCE(v.description, '') = ''`); err != nil {
		return err
	}
	if err := c.exec(ctx, "definition_taxonomy", `
		INSERT INTO definition_taxonomy (definition_id, tenant_id, scope_tenant_id, namespace, external_id, asserted_by)
		SELECT v.id, NULL, $1::uuid, 'CWE', cw,
		       (ARRAY['nvd','cve_list','osv','ghsa','kev','rule_catalog'])[1 + (hashtext(v.cve_id) & 7) % 6]
		FROM vulnerabilities v JOIN cve_records r ON r.cve_id = v.cve_id CROSS JOIN LATERAL unnest(r.cwes) cw
		WHERE v.tenant_id IS NULL AND v.cve_id LIKE 'CVE-2099-%' ON CONFLICT DO NOTHING`, zeroScope); err != nil {
		return err
	}
	if err := c.exec(ctx, "definition_taxonomy", `
		INSERT INTO definition_taxonomy (definition_id, tenant_id, scope_tenant_id, namespace, external_id, asserted_by)
		SELECT v.id, NULL, $1::uuid, ns, ext, 'rule_catalog'
		FROM vulnerabilities v,
		     LATERAL (VALUES ('OWASP:2021', 'A03'), ('CAPEC', 'CAPEC-43'), ('ATTACK', 'T1190')) t(ns, ext)
		WHERE v.tenant_id IS NULL AND v.cve_id LIKE 'CVE-2099-%' AND (hashtext(v.cve_id) & 3) = 0 ON CONFLICT DO NOTHING`, zeroScope); err != nil {
		return err
	}
	if c.TenantID == "" {
		return nil
	}
	if err := c.exec(ctx, "vulnerabilities", `
		INSERT INTO vulnerabilities (title, description, severity, status, tenant_id, scope_tenant_id, kind, namespace, external_id, lifecycle, origin)
		VALUES ('Seedfull organization-owned weakness', 'Defined by the synthetic organization: an internal hardening rule (example.com).', 'medium', 'open', $1, $1, 'misconfiguration', 'ORG', 'SEEDFULL-1', 'published', 'tenant')
		ON CONFLICT DO NOTHING`, c.TenantID); err != nil {
		return err
	}
	return c.exec(ctx, "definition_taxonomy", `
		INSERT INTO definition_taxonomy (definition_id, tenant_id, scope_tenant_id, namespace, external_id, asserted_by)
		SELECT v.id, $1::uuid, $1::uuid, t.ns, t.ext, t.by
		FROM vulnerabilities v, (VALUES ('CWE','CWE-16','tenant'), ('OWASP:2021','A05','report')) t(ns, ext, by)
		WHERE v.tenant_id = $1 AND v.namespace = 'ORG' AND v.external_id = 'SEEDFULL-1' ON CONFLICT DO NOTHING`, c.TenantID)
}

// cardSpec is one advisory card and the revisions it goes through.
type cardSpec struct {
	Num            int
	Level, Exploit string
	State, Mode    string
	Vulns          []string
	ProdIdx        []int
	Revisions      int // 3: reported, reviewed, withdrawn
	Long           bool
}

func cardSpecs(cves []string) []cardSpec {
	pick := func(i, n int) []string {
		out := make([]string, 0, n)
		for j := 0; j < n; j++ {
			out = append(out, cves[(i*3+j)%len(cves)])
		}
		return dedupeStrings(out)
	}
	return []cardSpec{
		{Num: 1, Level: modCritical, Exploit: "exploited_itw", State: wordReviewed, Mode: modeTwoPerson, Vulns: pick(0, 2), ProdIdx: []int{0, 1}},
		{Num: 2, Level: critHigh, Exploit: "poc_public", State: wordReported, Vulns: pick(1, 1), ProdIdx: []int{2}},
		{Num: 3, Level: critHigh, Exploit: "weaponised", State: wordReviewed, Mode: "single_review", Vulns: pick(2, 3), ProdIdx: []int{4, 5}},
		{Num: 4, Level: critMedium, Exploit: "vendor_confirmed_exploited", State: wordReviewed, Mode: modeTwoPerson, Vulns: pick(3, 2), ProdIdx: []int{6}},
		{Num: 5, Level: critLow, Exploit: wordNone, State: wordReviewed, Mode: modeTwoPerson, Vulns: pick(4, 1), ProdIdx: []int{8}},
		{Num: 6, Level: modCritical, Exploit: "weaponised", State: wordWithdrawn, Mode: modeTwoPerson, Vulns: pick(5, 2), ProdIdx: []int{9, 10}, Revisions: 3},
		{Num: 7, Level: modCritical, Exploit: "exploited_itw", State: wordReviewed, Mode: modeTwoPerson, Vulns: pick(6, 4), ProdIdx: []int{0, 2, 4, 5}, Long: true},
		{Num: 8, Level: critMedium, Exploit: "poc_public", State: wordReported, Vulns: pick(7, 2), ProdIdx: []int{12, 13}},
	}
}

// buildCard returns revision rev (1-based) of the card.
func buildCard(sp cardSpec, rev int, now time.Time) *advisory.Card {
	pub := now.AddDate(0, 0, -30+sp.Num)
	upd := pub.Add(time.Duration(rev) * 6 * time.Hour)
	src := []advisory.Source{
		{ID: tierVendor, URL: "https://www.example.com/advisories", Publisher: "Example vendor", Tier: tierVendor, Title: "Vendor advisories", RetrievedAt: upd},
		{ID: tierCert, URL: "https://www.example.net/cert/tr-1", Publisher: "Example CERT", Tier: tierCert, Title: "Technical report", RetrievedAt: upd},
		{ID: "press", URL: "https://www.example.org/news/1", Publisher: "Example news", Tier: "press", Title: "Coverage", RetrievedAt: upd},
	}
	cited := []string{tierVendor, tierCert}
	c := &advisory.Card{
		Schema: advisory.Schema, ID: fmt.Sprintf("OCA-2099-%04d", sp.Num), Revision: rev,
		Title:       fmt.Sprintf("Example Product %d: remote code execution under active exploitation", sp.Num),
		Summary:     "Synthetic advisory for the review stack. A flaw in an example product lets a remote attacker run code; the vendor fixed it in 2.4.9 and 2.5.2.",
		PublishedAt: pub, UpdatedAt: upd, Sources: src,
		Severity:     advisory.Fact{Level: sp.Level, Note: "Vendor rating", Sources: cited},
		Exploitation: advisory.Fact{Status: sp.Exploit, Note: "Observed against example.org hosts.", Sources: cited},
		History:      []advisory.Change{{Revision: 1, At: pub, Note: "First version."}},
	}
	for i := 2; i <= rev; i++ {
		c.History = append(c.History, advisory.Change{Revision: i, At: pub.Add(time.Duration(i) * 6 * time.Hour), Note: fmt.Sprintf("Revision %d.", i)})
	}
	for _, v := range sp.Vulns {
		c.Vulns = append(c.Vulns, advisory.Vuln{ID: v, Title: "Flaw tracked as " + v, Sources: cited})
	}
	c.Vulns = append(c.Vulns, advisory.Vuln{ID: ghsaID(c.ID), Title: "Package advisory for the same flaw", Sources: cited})
	var keys []string
	for _, pi := range sp.ProdIdx {
		p := buildProduct(pi)
		if p.CPEVendor == nil {
			p = buildProduct(pi + 1)
		}
		key := p.Key
		if p.PURLType != nil && p.CPEVendor == nil {
			continue
		}
		keys = append(keys, key)
		c.Products = append(c.Products, advisory.Product{Key: key, Name: strings.TrimSpace(p.Name)})
	}
	ids := make([]string, 0, len(c.Vulns))
	for _, v := range c.Vulns {
		ids = append(ids, v.ID)
	}
	for i, k := range keys {
		af := advisory.Affected{Product: k, Vulns: ids, Sources: cited, Versions: advisory.VersionsPublished,
			Ranges:     []advisory.Range{{Branch: "stable", Introduced: "1.9.5", Fixed: "2.4.9"}, {Branch: "mainline", Introduced: "2.5.0", LastAffected: "2.5.1"}},
			Conditions: []advisory.Condition{{Predicate: "http2_enabled", Note: "Only with HTTP/2 turned on."}}}
		if i%2 == 1 {
			af.Versions, af.Ranges, af.Conditions = advisory.VersionsNotPublished, nil, nil
		}
		c.Affected = append(c.Affected, af)
	}
	c.PoC = []advisory.Link{{URL: "https://www.example.org/write-up", Kind: "write_up", Title: "Write-up", FirstSeen: pub.Format("2006-01-02"), Sources: cited}}
	c.Workarounds = []advisory.Workaround{{Text: "Turn HTTP/2 off until the update is applied.", Blocks: ids[:1], Caveat: "Leaves other flaws open.", Sources: cited}}
	c.Detection = []advisory.Detection{{Kind: "safe_check", Text: "Check the negotiated protocol (ALPN h2) on the service.", Sources: cited}}
	if sp.Long {
		c.Title = Truncate(strings.Repeat("Long advisory title ", 20), 160)
		c.Summary = Truncate(strings.Repeat("Summary sentence for the maximum-length card. ", 20), 600)
		c.Nicknames = []string{"Alpha", "Bravo", "Charlie", "Delta", "Echo", "Foxtrot", "Golf", "Hotel"}
		c.Detection = append(c.Detection, advisory.Detection{Kind: "log_hint", Text: "Look for unusual restarts.", Sources: cited},
			advisory.Detection{Kind: "version_check", Text: "Compare the version with the fixed one.", Sources: cited})
		c.PoC = append(c.PoC, advisory.Link{URL: "https://www.example.org/exploit", Kind: "exploit_code", Title: "Code", Sources: cited},
			advisory.Link{URL: "https://www.example.org/template", Kind: "scanner_template", Title: "Template", Sources: cited})
	}
	state := sp.State
	if sp.Revisions == 3 {
		state = []string{wordReported, wordReviewed, wordWithdrawn}[rev-1]
	}
	c.Review = advisory.Review{State: state, Author: "author1"}
	if state != wordReported {
		at := upd.Add(time.Hour)
		c.Review.ReviewedAt, c.Review.Mode, c.Review.ReviewedBy = &at, sp.Mode, "reviewer1"
		if sp.Mode == "single_review" {
			c.Review.ReviewedBy = "author1"
		}
	}
	if state == wordWithdrawn {
		c.Review.WithdrawnReason = "The vendor retracted the report."
	}
	return c
}

func (c *Catalog) writeCards(ctx context.Context, specs []cveSpec) error {
	var kev []string
	for _, s := range specs {
		if s.KEV != nil && s.Status != cveRejected {
			kev = append(kev, s.ID)
		}
	}
	if len(kev) == 0 {
		return nil
	}
	repo := postgres.NewAdvisoryCardRepository(&postgres.DB{DB: c.DB})
	sum := sha256.Sum256([]byte("seedfull-cards-stream"))
	for rev := 1; rev <= 3; rev++ {
		var cards []*advisory.Card
		for _, sp := range cardSpecs(kev) {
			if rev > 1 && sp.Revisions != 3 {
				continue
			}
			card := buildCard(sp, rev, c.Now)
			if err := card.Validate(); err != nil {
				return err
			}
			cards = append(cards, card)
		}
		res, err := repo.Apply(ctx, cards, advisory.StreamApplied{Sequence: uint64(c.seq) + uint64(rev), FileSHA256: hex.EncodeToString(sum[:]), AsOf: c.Now}, c.Now) //nolint:gosec // small positive
		if err != nil {
			return err
		}
		c.Inserted["advisory_cards"] += int64(res.Published + res.Updated + res.Withdrawn)
	}
	for _, t := range []string{"advisory_card_products", "advisory_card_revisions", "advisory_card_stream", "advisory_card_vulns"} {
		var n int64
		_ = c.DB.QueryRowContext(ctx, "SELECT count(*) FROM "+quoteIdent(t)).Scan(&n)
		c.Inserted[t] = n
	}
	return nil
}

// writeAlerts adds the synthetic tenant's emerging-threat alerts for the KEV
// ids, so the widget joins the catalog (KEV, EPSS) and the cards.
func (c *Catalog) writeAlerts(ctx context.Context, specs []cveSpec) error {
	if c.TenantID == "" {
		return nil
	}
	levels, tiers := []string{"immediate", "digest", "listed"}, []string{"confirmed", "possible"}
	states := []string{"new", "acknowledged", "remediating", "not_affected", modResolved}
	n := 0
	for _, s := range specs {
		if s.KEV == nil || s.Status == cveRejected || n >= 12 {
			continue
		}
		n++
		sev := critHigh
		if s.Severity != nil {
			sev = *s.Severity
		}
		breakdown, _ := json.Marshal(map[string]any{"kev": 40, "epss": 20, "exposure": 15, "criticality": 10})
		if err := c.exec(ctx, "threat_alerts", `
			INSERT INTO threat_alerts (tenant_id, vuln_id, title, severity, level, tier, state, ets, ets_breakdown, in_kev, kev_ransomware, epss,
			    confirmed_assets, possible_assets, likely_assets, internet_facing_assets, last_event_kind, source_at, event_at, planned_at,
			    held, baseline, grouped_into_card)
			SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, true, $10, $11, $12, $13, $14, $15, 'kev_added', $16, $16, $16, false, false,
			    (SELECT card_id FROM advisory_card_vulns WHERE vuln_id = $2 ORDER BY card_id LIMIT 1)
			ON CONFLICT (tenant_id, vuln_id) DO NOTHING`,
			c.TenantID, s.ID, Truncate(s.KEV.Name, 200), sev, levels[n%3], tiers[n%2], states[n%5], 40+n*5, string(breakdown),
			s.KEV.Ransomware != nil && *s.KEV.Ransomware == "Known", float32(s.EPSS), n%4, n%3, n%2, n%2, c.Now.Add(-time.Duration(n)*time.Hour)); err != nil {
			return err
		}
	}
	return nil
}

func (c *Catalog) writeFeedState(ctx context.Context) error {
	hexd := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	q := []struct {
		table, sql string
		args       []any
	}{
		{"feed_checkpoints", `INSERT INTO feed_checkpoints (feed, applied_sequence, in_progress_sequence, kind, manifest_sha256, next_chunk) VALUES
			('programfeed', 17, 18, 'snapshot', $1, 3), ('programfeed-local', 5, 0, 'delta', $2, 0) ON CONFLICT (feed) DO NOTHING`, []any{hexd("pf"), hexd("pfl")}},
		{"program_feed_state", `INSERT INTO program_feed_state (id, applied_sequence, keyset_version) VALUES (1, 17, 3), (2, 5, 1) ON CONFLICT (id) DO NOTHING`, nil},
		{"program_feed_sources", `INSERT INTO program_feed_sources (source, enabled, reason, changed_by, changed_at)
			VALUES ('local_bundle', false, 'Synthetic review stack: the operator bundle stays off.', 'platform.admin@seedfull.example.com', $1) ON CONFLICT (source) DO NOTHING`, []any{c.Now.Add(-48 * time.Hour)}},
		{"content_catalog_trust", `INSERT INTO content_catalog_trust (id, keyset_version, index_sequence, index_digest, index_expires_at, revocations_sequence, revocations_digest, revocations_issued_at, revocations_expires_at, imported_at)
			VALUES (1, 3, 41, $1, $2, 9, $3, $4, $5, $4)
			ON CONFLICT (id) DO UPDATE SET keyset_version = EXCLUDED.keyset_version, index_sequence = EXCLUDED.index_sequence, index_digest = EXCLUDED.index_digest,
			  index_expires_at = EXCLUDED.index_expires_at, revocations_sequence = EXCLUDED.revocations_sequence, revocations_digest = EXCLUDED.revocations_digest,
			  revocations_issued_at = EXCLUDED.revocations_issued_at, revocations_expires_at = EXCLUDED.revocations_expires_at, imported_at = EXCLUDED.imported_at
			WHERE content_catalog_trust.index_digest IS NULL`,
			[]any{"sha256:" + hexd("index"), c.Now.AddDate(1, 0, 0), "sha256:" + hexd("rev"), c.Now.Add(-12 * time.Hour), c.Now.AddDate(0, 6, 0)}},
	}
	for _, e := range q {
		if err := c.exec(ctx, e.table, e.sql, e.args...); err != nil {
			return err
		}
	}
	rev := []struct {
		pkg, ver, dig *string
		sev, reason   string
		seq           int64
	}{
		{nil, nil, ptr("sha256:" + hexd("bad-1")), modCritical, "Digest revoked: the package carried a vulnerable dependency.", 1},
		{ptr("example/content-pack"), ptr("1.2.0"), nil, critHigh, EdgeText(0, 400), 2},
		{ptr(strings.Repeat("p", 81)), ptr(strings.Repeat("9", 64)), nil, critMedium, MaxText(2000), 3},
		{ptr("example/old-pack"), nil, nil, critLow, "The whole package is retired.", 4},
	}
	for _, r := range rev {
		if err := c.exec(ctx, "content_revocations", `
			INSERT INTO content_revocations (package_id, version, digest, reason, severity, revoked_at, list_sequence) VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`,
			r.pkg, r.ver, r.dig, r.reason, r.sev, c.Now.Add(-time.Duration(r.seq)*24*time.Hour), r.seq); err != nil {
			return err
		}
	}
	feed := releasefeed.Feed{Kind: releasefeed.FeedKind, Sequence: 12, IssuedAt: c.Now.Add(-6 * time.Hour), ExpiresAt: c.Now.AddDate(0, 1, 0),
		Releases:   []releasefeed.Release{{Version: "0.20.0", PublishedAt: c.Now.AddDate(0, -2, 0), NotesURL: "https://www.example.com/releases/0.20.0"}},
		Advisories: []releasefeed.Advisory{{ID: "OCSA-2099-0001", Severity: critMedium, Title: "Example advisory for an old release", Introduced: "0.1.0", FixedIn: "0.2.0", PublishedAt: c.Now.AddDate(0, -3, 0), URL: "https://www.example.com/advisories/OCSA-2099-0001"}},
		Components: []releasefeed.Component{{Component: "sensor", Version: "0.20.0", PublishedAt: c.Now.AddDate(0, -2, 0), NotesURL: "https://www.example.com/releases/sensor-0.20.0", Digest: "sha256:" + hexd("sensor")}}}
	fb, _ := json.Marshal(feed)
	if err := c.exec(ctx, "version_check_state", `
		INSERT INTO version_check_state (id, feed, origin, feed_digest, applied_sequence, applied_at, last_attempt_at, last_error, consecutive_failures, next_check_at)
		VALUES (1, $1::jsonb, 'import', $2, 12, $3, $4, $5, 2, $6)
		ON CONFLICT (id) DO UPDATE SET feed = EXCLUDED.feed, origin = EXCLUDED.origin, feed_digest = EXCLUDED.feed_digest, applied_sequence = EXCLUDED.applied_sequence,
		  applied_at = EXCLUDED.applied_at, last_attempt_at = EXCLUDED.last_attempt_at, last_error = EXCLUDED.last_error, consecutive_failures = EXCLUDED.consecutive_failures
		WHERE version_check_state.feed IS NULL`,
		string(fb), hexd(string(fb)), c.Now.Add(-6*time.Hour), c.Now.Add(-1*time.Hour), Truncate("fetch failed: example.com unreachable (synthetic)", 500), c.Now.Add(6*time.Hour)); err != nil {
		return err
	}
	// Sync status: one failing and one running source beside the real ones.
	for i, src := range []string{srcNVD, srcOSV, "advisory_cards", "program_feed", "ghsa"} {
		status, errText := []string{"success", wordFailed, "running", "pending", "success"}[i], (*string)(nil)
		if status == wordFailed {
			errText = ptr(MaxText(1500))
		}
		if err := c.exec(ctx, "threat_intel_sync_status", `
			INSERT INTO threat_intel_sync_status (source_name, last_sync_at, last_sync_status, last_sync_error, records_synced, sync_duration_ms, next_sync_at, sync_interval_hours, is_enabled, metadata, data_date)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11) ON CONFLICT (source_name) DO NOTHING`,
			src, c.Now.Add(-time.Duration(i+1)*time.Hour), status, errText, 1000*(i+1), 1500*(i+2), c.Now.Add(time.Duration(24-i)*time.Hour), 6+i*6, i != 3,
			fmt.Sprintf(`{"origin":"synthetic","note":"seedfull","index":%d}`, i), c.Now.AddDate(0, 0, -i)); err != nil {
			return err
		}
	}
	return nil
}

func (c *Catalog) writePrograms(ctx context.Context) error {
	for i := 0; i < 10; i++ {
		p := buildProgram(i, c.Now)
		if err := p.Validate(); err != nil {
			return fmt.Errorf("program %d: %w", i, err)
		}
		items, _ := json.Marshal(p.Items)
		rules, _ := json.Marshal(p.Rules)
		prov, _ := json.Marshal(p.Provenance)
		stream := bountyprogram.StreamSigned
		seq := int64(1 + i)
		if p.LocalOnly {
			stream, seq = bountyprogram.StreamLocal, int64(1+i%5)
		}
		if err := c.exec(ctx, "public_programs", `
			INSERT INTO public_programs (feed_id, source, platform, handle, name, program_url, program_type, status, offers_bounty, scope_published, scope_items, rules,
			    terms_text, terms_url, terms_doc_sha256, content_sha256, provenance, feed_stream, as_of, removed_at, feed_sequence)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12::jsonb,$13,$14,$15,$16,$17::jsonb,$18,$19,$20,$21) ON CONFLICT (feed_id) DO NOTHING`,
			p.FeedID, p.Source, p.Platform, p.Handle, p.Name, p.URL, p.Type, p.Status, p.OffersBounty, p.ScopePublished, string(items), string(rules),
			p.TermsText, p.TermsURL, p.TermsDocSHA256, p.TermsSHA256, string(prov), stream, p.AsOf, p.RemovedAt, seq); err != nil {
			return err
		}
	}
	return nil
}

func buildProgram(i int, now time.Time) *bountyprogram.PublicProgram {
	src := []string{"seedhub", "examplebounty", "local"}[i%3]
	handle := fmt.Sprintf("seedfull-program-%02d", i)
	p := &bountyprogram.PublicProgram{
		FeedID: src + ":" + handle, Source: src, Platform: []string{"Seed Hub", "Example Bounty", ""}[i%3],
		Name: fmt.Sprintf("Seedfull program %d %s", i, []string{"", "Tên chương trình tiếng Việt", "プログラム", "برنامج"}[i%4]),
		URL:  fmt.Sprintf("https://www.example.com/programs/%s", handle),
		Type: []string{"bounty", "vdp"}[i%2], Status: []string{wordOpen, wordOpen, "paused", "closed"}[i%4],
		OffersBounty: i%2 == 0, ScopePublished: i%5 != 4, AsOf: now.Add(-time.Duration(i) * 24 * time.Hour),
		TermsText: fmt.Sprintf("Synthetic terms %d: test only the listed example.com hosts, no denial of service, report privately.", i),
		TermsURL:  "https://www.example.org/terms/" + handle, TermsDocSHA256: fmt.Sprintf("%064x", i+1),
		LocalOnly: src == "local",
		Rules: bountyprogram.Rules{RateLimitRPS: 5 + i, UserAgent: "seedfull-researcher/1.0", IdentificationRequired: i%2 == 0,
			RequiredHeaders: []bountyprogram.Header{{Name: "X-Bug-Bounty", Value: "seedfull"}}, Forbidden: []string{"dos", "social_engineering"},
			Notes: "Synthetic rules.", TestingWindows: []bountyprogram.TestingWindow{{Days: []string{"mon", "tue", "wed"}, Start: "09:00", End: "17:00", Timezone: wordUTC}}},
		Provenance: bountyprogram.FeedProvenance{Source: src, SourceURL: "https://www.example.com/feeds/" + src, FetchedAt: now.Add(-time.Hour),
			Dataset: "example/programs", DatasetCommit: fmt.Sprintf("%040x", i+1), OriginalPlatform: "Example Platform", OriginalURL: "https://www.example.net/p/" + handle, LastChanged: now.Add(-48 * time.Hour)},
	}
	conf := []string{wordPublished, "published_by_platform", "inferred"}
	p.Items = []bountyprogram.Item{
		{Raw: fmt.Sprintf("app%d.example.com", i), InScope: true, Kind: bountyprogram.KindDomain, TargetType: modDomain, Pattern: fmt.Sprintf("app%d.example.com", i), Confidence: conf[i%3]},
		{Raw: "*.example.org", InScope: true, Kind: bountyprogram.KindWildcard, TargetType: "subdomain", Pattern: "*.example.org", Confidence: wordPublished},
		{Raw: "203.0.113.0/24", InScope: true, Kind: bountyprogram.KindCIDR, TargetType: modCIDR, Pattern: "203.0.113.0/24", Confidence: wordPublished},
		{Raw: "https://api.example.com/v1", InScope: true, Kind: bountyprogram.KindURL, TargetType: "url", Pattern: "https://api.example.com/v1", Confidence: wordPublished},
		{Raw: "internal.example.com", InScope: false, Kind: bountyprogram.KindDomain, TargetType: modDomain, Pattern: "internal.example.com", Confidence: wordPublished},
		{Raw: "Mobile app (iOS)", InScope: true, Kind: bountyprogram.KindOther, Note: "not scannable", Confidence: "inferred"},
	}
	if p.Status == "closed" {
		t := now.Add(-24 * time.Hour)
		p.RemovedAt = &t
	}
	if i == 0 { // widest terms
		p.TermsText = strings.Repeat("Terms sentence for the widest program text. ", 440) // ~19 kB, ASCII
	}
	return p
}

func (c *Catalog) writeRelay(ctx context.Context) error {
	var sensorID *string
	var sid string
	if err := c.DB.QueryRowContext(ctx, `SELECT id::text FROM sensors ORDER BY created_at LIMIT 1`).Scan(&sid); err == nil {
		sensorID = &sid
	}
	type fileRef struct {
		feed, name string
		data       []byte
	}
	var files []fileRef
	rounds := []struct {
		feed, phase, status string
		code, detail        string
	}{
		{feedVuln, "imported", "done", "", ""},
		{feedVuln, "chunks", wordOpen, "", ""},
		{"versioncheck", "head", wordRefused, "feed_too_old", "The release feed is older than the one already applied."},
		{feedVuln, "manifests", "expired", "round_expired", Truncate(MaxText(300), 300)},
		{"versioncheck", wordFailed, wordFailed, strings.Repeat("c", 64), "The relay could not reach the origin (synthetic)."},
	}
	for i, r := range rounds {
		id := uuid.NewSHA1(uuid.NameSpaceOID, []byte(fmt.Sprintf("seedfull-relay-round-%d", i))).String()
		data := []byte(fmt.Sprintf(`{"synthetic":true,"round":%d,"feed":%q}`, i, r.feed))
		sum := sha256.Sum256(data)
		fl := []map[string]any{{"name": "manifest.json", "sha256": hex.EncodeToString(sum[:]), "size": len(data), "max_bytes": 1 << 20}}
		fj, _ := json.Marshal(fl)
		var report any
		delivered := int64(0)
		var deliveredAt *time.Time
		if r.status == "done" || r.status == wordRefused {
			rb, _ := json.Marshal(map[string]any{"files": []map[string]any{{"name": "manifest.json", "status": "delivered", "bytes": len(data), "sha256": hex.EncodeToString(sum[:])}}, wordRefused: r.code})
			report, delivered = string(rb), int64(len(data))
			t := c.Now.Add(-time.Duration(i) * time.Hour)
			deliveredAt = &t
		}
		var claimed *time.Time
		if sensorID != nil && r.status != wordOpen {
			t := c.Now.Add(-time.Duration(i+1) * time.Hour)
			claimed = &t
		}
		sens := sensorID
		if r.status == wordOpen {
			sens = nil
		}
		if err := c.exec(ctx, "feed_relay_rounds", `
			INSERT INTO feed_relay_rounds (id, sensor_id, claimed_at, feed, phase, status, origins, files, report, delivered_bytes, error_code, error_detail, created_at, expires_at, delivered_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb,$9::jsonb,$10,$11,$12,$13,$14,$15) ON CONFLICT (id) DO NOTHING`,
			id, sens, claimed, r.feed, r.phase, r.status, `["https://feeds.example.com/`+r.feed+`"]`, string(fj), report, delivered, r.code, r.detail,
			c.Now.Add(-time.Duration(i+2)*time.Hour), c.Now.Add(-time.Duration(i)*time.Minute-time.Minute), deliveredAt); err != nil {
			return err
		}
		files = append(files, fileRef{r.feed, fmt.Sprintf("manifest-%d.json", i), data})
	}
	maxData := make([]byte, 4096)
	files = append(files, fileRef{feedVuln, "chunk-0001.bin", maxData})
	for i, f := range files {
		sum := sha256.Sum256(f.data)
		var round *string
		if i < len(rounds) {
			r := uuid.NewSHA1(uuid.NameSpaceOID, []byte(fmt.Sprintf("seedfull-relay-round-%d", i))).String()
			round = &r
		}
		if err := c.exec(ctx, "feed_relay_files", `
			INSERT INTO feed_relay_files (feed, name, sha256, size, data, round_id, received_at) VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (feed, name) DO NOTHING`,
			f.feed, f.name, hex.EncodeToString(sum[:]), len(f.data), f.data, round, c.Now.Add(-time.Duration(i)*time.Hour)); err != nil {
			return err
		}
	}
	return nil
}
