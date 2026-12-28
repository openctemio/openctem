package postgres

import (
	"context"
	"math"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
)

// droppedFindingsIndexes are the findings indexes that no query read (or that
// another index with the same leading columns already served), dropped one
// migration each (findings_drop_<name>_index) so that inserts and non-HOT
// updates of findings maintain fewer indexes.
var droppedFindingsIndexes = []string{
	"asvs_control",
	"asvs_section",
	"baseline_state",
	"compliance",
	"compliance_control",
	"compliance_framework_result",
	"ctem_priority",
	"cwe_ids",
	"exposure_vector",
	"fix_available",
	"has_remediation",
	"high_risk_exposure",
	"internet_exposed",
	"network_exposed",
	"misconfig_resource_type",
	"misconfig_type_policy",
	"misconfig_policy",
	"secret_type",
	"secret_service_valid",
	"secret_valid",
	"owasp_ids",
	"remediation",
	"risk",
	"tags",
	"tenant_native_vuln_id",
	"tenant_vex_status",
	"title",
	"web3_chain_contract",
	"web3_contract",
	"web3_swc",
	"tenant_ingest_channel",
	"asset_id_notnull",
	"component_id",
	"dashboard",
	"open_severity",
	"priority_class",
}

func TestFindingsDropUnusedIndexes_DB(t *testing.T) {
	dir := "../../../migrations"
	db := testdb.PrivateDatabase(t, "findings_unused_idx", dir)
	first := math.MaxInt
	for _, n := range droppedFindingsIndexes {
		first = min(first, testdb.MigrationVersion(t, dir, "findings_drop_"+n+"_index"))
	}

	present := func() map[string]bool {
		t.Helper()
		rows, err := db.QueryContext(context.Background(), `
			SELECT c.relname FROM pg_index x JOIN pg_class c ON c.oid = x.indexrelid
			WHERE x.indrelid = 'public.findings'::regclass AND x.indisvalid`)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		out := map[string]bool{}
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				t.Fatal(err)
			}
			out[n] = true
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	check := func(stage string, want bool) {
		t.Helper()
		got := present()
		for _, n := range droppedFindingsIndexes {
			if got["idx_findings_"+n] != want {
				t.Errorf("%s: idx_findings_%s present=%v, want %v", stage, n, got["idx_findings_"+n], want)
			}
		}
		// A later migration replaced the index of the default order by one
		// with the same first columns; going down brings the old one back.
		order := "idx_findings_tenant_priority_due"
		if want {
			order = "idx_findings_tenant_priority_sort"
		}
		// The indexes that serve what the dropped ones did stay.
		for _, n := range []string{"idx_findings_asset_id_status", "idx_findings_component_tenant",
			"idx_findings_tenant_status", "idx_findings_tenant_severity", order,
			"idx_findings_tenant_type", "idx_findings_title_trgm"} {
			if !got[n] {
				t.Errorf("%s: %s missing", stage, n)
			}
		}
	}
	check("after up", false)
	testdb.Migrate(t, db, dir, first, math.MaxInt, true)
	check("after down", true)
	testdb.Migrate(t, db, dir, first, math.MaxInt, false)
	check("after up again", false)
}
