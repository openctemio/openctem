package assetlist

import (
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assetfreshness"
)

// When an asset was last scanned (docs/architecture/asset-last-scan.md). A
// risk score of 0 means "nothing found" only for an asset somebody looked
// at, so the console asks this before it says so.
//
// A scan is a check that reached the asset itself: a finished check of the
// coverage ledger, a report of a tool that probed it, a host the run log
// names, a code scan of a repository, or a scanner finding seen on it.
// Passive look-ups (DNS, registration, network owner) are not scans, and a
// finding a person wrote is not one either: who works on which asset stays
// with the people who may read that finding.

// personFindingSources are the finding sources a person writes, not a scan.
const personFindingSources = `('manual', 'pentest', 'bug_bounty', 'red_team', 'audit', 'incident', 'threat_intel')`

// activeFreshnessClasses are the attribute classes only a probe of the
// asset observes, as SQL literals.
func activeFreshnessClasses() string {
	var out []string
	for _, s := range assetfreshness.Specs() {
		if !s.Passive {
			out = append(out, "'"+string(s.Class)+"'")
		}
	}
	return strings.Join(out, ", ")
}

// lastScanSource is one place a scan leaves a trace: the time expression and
// the FROM ... WHERE that selects the asset's rows (alias A.).
type lastScanSource struct{ at, from string }

// lastScanSources lists them, the findings last (LastScanSQL).
func lastScanSources() []lastScanSource {
	repo := "A.asset_type = '" + string(asset.AssetTypeRepository) + "' AND "
	return []lastScanSource{
		{"ls.last_success_at", `asset_coverage ls WHERE ls.tenant_id = A.tenant_id AND ls.asset_id = A.id
			AND ls.last_success_at IS NOT NULL AND ls.state <> 'not_applicable' AND ls.capability NOT LIKE 'dns.%'`},
		{"ls.observed_at", `asset_attribute_freshness ls WHERE ls.tenant_id = A.tenant_id AND ls.asset_id = A.id
			AND ls.class IN (` + activeFreshnessClasses() + `)`},
		{"ls.last_at", `scan_run_log_hosts ls WHERE ls.tenant_id = A.tenant_id AND ls.host = ` + HostSQL("A") + `
			AND NOT ls.outside_targets`},
		{"ls.last_scanned_at", `asset_repositories ls WHERE ` + repo + `ls.asset_id = A.id AND ls.last_scanned_at IS NOT NULL`},
		{"GREATEST(ls.last_scanned_at, ls.last_full_scan_at)", `repository_branches ls WHERE ` + repo + `ls.repository_id = A.id
			AND (ls.last_scanned_at IS NOT NULL OR ls.last_full_scan_at IS NOT NULL)`},
		{"COALESCE(ls.evaluated_at, ls.created_at)", `ci_runs ls WHERE ` + repo + `ls.tenant_id = A.tenant_id
			AND ls.repository_asset_id = A.id AND ls.reports_count > 0`},
		{"ls.last_seen_at", `findings ls WHERE ls.tenant_id = A.tenant_id AND ls.asset_id = A.id
			AND ls.source NOT IN ` + personFindingSources},
	}
}

// LastScanSQL is when the asset (an assets alias) was last scanned, NULL
// when it never was. The findings come last and are read only when no other
// trace gives a time: one asset can hold a hundred thousand of them.
func LastScanSQL(a string) string {
	src := lastScanSources()
	parts := make([]string, len(src))
	for i, s := range src {
		parts[i] = "(SELECT MAX(" + s.at + ") FROM " + s.from + ")"
	}
	last := len(parts) - 1
	return strings.ReplaceAll("COALESCE(GREATEST("+strings.Join(parts[:last], ",\n\t\t")+"),\n\t\t"+parts[last]+")", "A.", a+".")
}

// NeverScannedSQL is LastScanSQL IS NULL, stopping at the first trace.
func NeverScannedSQL(a string) string {
	src := lastScanSources()
	parts := make([]string, len(src))
	for i, s := range src {
		parts[i] = "NOT EXISTS (SELECT 1 FROM " + s.from + ")"
	}
	return strings.ReplaceAll("("+strings.Join(parts, "\n\t\tAND ")+")", "A.", a+".")
}
