package main

// On a private migrated database: the catalog writer fills every catalog
// table it owns, joins the synthetic tenant's alerts to KEV and EPSS, and a
// rerun adds nothing.
//
// The catalog tables are global (no tenant column) and other packages' tests
// write them while `go test ./...` runs every package at once. Counting whole
// tables on the shared test database therefore counted their rows too, and the
// rerun check failed whenever one of them inserted between the two counts. A
// private database holds only what this test writes, so whole-table counts
// prove what they claim, and dropping it replaces the cleanup that deleted
// CVE-2099-* rows other packages' tests also use.

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/testdb"
)

func TestCatalogFillsEveryTableAndIsIdempotent(t *testing.T) {
	db := testdb.PrivateDatabase(t, "seedcatalog", filepath.Join("..", "..", "migrations"))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	suffix := uuid.NewString()[:8]
	tid := mkTenant(t, db, "seedfull-cat-"+suffix, "owner."+suffix+"@seedfull.example.com")

	c := &Catalog{DB: db, Now: time.Now().UTC(), TenantID: tid}
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"cve_records", "kev_catalog", "epss_scores", "epss_score_history", "vuln_id_aliases", "vuln_events", "vuln_event_state",
		"vulnerability_affected", "software_version_vulns", "cve_feed_products", "taxonomy_entries", "definition_taxonomy", "advisory_cards",
		"advisory_card_products", "advisory_card_revisions", "advisory_card_stream", "advisory_card_vulns", "public_programs", "program_feed_state",
		"program_feed_sources", "feed_checkpoints", "content_catalog_trust", "content_revocations", "version_check_state", "feed_relay_rounds",
		"feed_relay_files", "threat_intel_sync_status"} {
		var n int
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM "+quoteIdent(tbl)).Scan(&n); err != nil || n == 0 {
			t.Errorf("%s: %d rows after the catalog run (%v)", tbl, n, err)
		}
	}
	var joined int
	if err := db.QueryRowContext(ctx, `
		SELECT count(*) FROM threat_alerts a JOIN kev_catalog k ON k.cve_id = a.vuln_id JOIN epss_scores e ON e.cve_id = a.vuln_id
		WHERE a.tenant_id = $1`, tid).Scan(&joined); err != nil || joined == 0 {
		t.Errorf("alerts joined to KEV and EPSS: %d (%v)", joined, err)
	}
	if err := db.QueryRowContext(ctx, `
		SELECT count(*) FROM vulnerabilities v JOIN cve_records r ON r.cve_id = v.cve_id
		WHERE v.cve_id LIKE 'CVE-2099-4%' AND v.tenant_id IS NULL AND COALESCE(v.description, '') <> ''`).Scan(&joined); err != nil || joined == 0 {
		t.Errorf("enriched catalog entries joined to records: %d (%v)", joined, err)
	}

	tables := []string{"cve_records", "vulnerability_affected", "vuln_events", "software_version_vulns", "threat_alerts", "public_programs", "vuln_event_state", "kev_catalog"}
	count := func() map[string]int64 {
		out := map[string]int64{}
		for _, tbl := range tables {
			var n int64
			_ = db.QueryRowContext(ctx, "SELECT count(*) FROM "+quoteIdent(tbl)).Scan(&n)
			out[tbl] = n
		}
		return out
	}
	before := count()
	if err := (&Catalog{DB: db, Now: time.Now().UTC(), TenantID: tid}).Run(ctx); err != nil {
		t.Fatal(err)
	}
	for tbl, n := range count() {
		if n != before[tbl] {
			t.Errorf("%s: %d rows, a rerun made %d", tbl, before[tbl], n)
		}
	}
}
