package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/lib/pq"
)

// Asset merge: every row that points at a merged asset is moved to the kept
// asset before the merged assets are deleted. Anything left behind is lost to
// ON DELETE CASCADE or orphaned by ON DELETE SET NULL.
//
// The tables below are the complete list. TestAssetMergeCoversEveryAssetReference
// compares it with every foreign key to assets (and every *asset_id column
// without one) in the migrated schema, so a new table cannot silently lose
// data in a merge again: it fails until the table is added here.

// mergeKey is one UNIQUE key of a table, excluding the asset column. nullSafe
// columns compare with IS NOT DISTINCT FROM, for indexes built over
// COALESCE(col, ...); the others compare with =, which matches a plain UNIQUE
// index (NULLs distinct) and a partial index WHERE col IS NOT NULL.
type mergeKey struct {
	cols     []string
	nullSafe []string
}

// mergeColUserID is the person column of the per-person keys below.
const mergeColUserID = "user_id"

// mergeColKind is the entry kind column of the tracker history key.
const mergeColKind = "kind"

// mergeRef is one column that references assets.id.
type mergeRef struct {
	table  string
	column string
	// tenantCol scopes every statement; "" when the table has none (the asset
	// ids themselves were checked against the tenant first).
	tenantCol string
	// idCol orders rows to pick a survivor among duplicates: "id" or "ctid".
	idCol string
	// keys are the UNIQUE keys that include the asset column. Empty: a plain
	// UPDATE cannot conflict. One empty mergeKey: at most one row per asset
	// (the asset column is the whole key).
	keys []mergeKey
}

var assetMergeRefs = []mergeRef{
	// No UNIQUE key on the asset column: plain move.
	{table: "findings", column: "asset_id", tenantCol: "tenant_id"},
	{table: "suppression_rules", column: "asset_id", tenantCol: "tenant_id"},
	{table: "sla_policies", column: "asset_id", tenantCol: "tenant_id"},
	{table: "scan_runs", column: "asset_id", tenantCol: "tenant_id"},
	{table: "exposure_events", column: "asset_id", tenantCol: "tenant_id"},
	{table: "runtime_telemetry_events", column: "endpoint_asset_id", tenantCol: "tenant_id"},
	{table: "threat_model_threats", column: "entry_point_asset_id", tenantCol: "tenant_id"},
	{table: "threat_model_threats", column: "hop_asset_id", tenantCol: "tenant_id"},
	{table: "threat_model_threats", column: "target_asset_id", tenantCol: "tenant_id"},
	// A retest's asset follows its finding (RFC-039): the per-asset in-flight
	// cap counts by asset_id.
	{table: "finding_retests", column: "asset_id", tenantCol: "tenant_id"},
	// CI runs and break-glass overrides (RFC-051) follow their repository.
	{table: "ci_runs", column: "repository_asset_id", tenantCol: "tenant_id"},
	{table: "ci_gate_overrides", column: "repository_asset_id", tenantCol: "tenant_id"},
	// A CI pipeline follows its repository (its identity is the provider's
	// repository id, not the asset).
	{table: "ci_pipelines", column: "repository_asset_id", tenantCol: "tenant_id"},
	{table: "web_endpoint_events", column: "origin_asset_id", tenantCol: "tenant_id"},
	{table: "api_specs", column: "origin_asset_id", tenantCol: "tenant_id"},
	// The merged asset's change timeline (RFC-069) joins the kept asset's.
	{table: "asset_change_events", column: "asset_id", tenantCol: "tenant_id"},
	// Web evidence captures (RFC-081) follow the asset; the newest per asset
	// are what the asset page shows, so the kept asset gains the history.
	{table: "asset_web_evidence", column: "asset_id", tenantCol: "tenant_id"},
	// A finding's injection point follows its finding's asset (correlation
	// is re-derived on the kept asset's next scan).
	{table: "finding_injection_points", column: "asset_id", tenantCol: "tenant_id"},
	// Watched pages (RFC-138) follow the asset. A watched URL is unique per
	// tenant, not per asset, so a move cannot conflict; the detected changes
	// of a watch name the asset too and move with it.
	{table: "web_watches", column: "asset_id", tenantCol: "tenant_id"},
	{table: "web_changes", column: "asset_id", tenantCol: "tenant_id"},
	// The services a version-match finding is observed on follow their asset
	// (the location key is unique per tenant, not per asset, so a move cannot
	// conflict); the matcher refreshes them on its next pass.
	{table: "finding_locations", column: "asset_id", tenantCol: "tenant_id"},

	// UNIQUE keys: drop the merged row when the kept asset already has the key.
	{table: "asset_services", column: "asset_id", tenantCol: "tenant_id", idCol: "id",
		keys: []mergeKey{{cols: []string{"port", "protocol"}}}},
	// Web endpoints of a merged origin (RFC-056); a template the kept origin
	// already has is dropped with its parameters.
	{table: "web_endpoints", column: "origin_asset_id", tenantCol: "tenant_id", idCol: "id",
		keys: []mergeKey{{cols: []string{"template_hash"}}}},
	// Software links (RFC-066): a version the kept asset already runs at the
	// same location is dropped.
	{table: "asset_software", column: "asset_id", tenantCol: "tenant_id", idCol: "id",
		keys: []mergeKey{{cols: []string{"software_version_id", "location"}}}},
	// Emerging-threat alert assets (RFC-117): the kept asset's row in an
	// alert wins; the next plan recomputes the alert from the kept asset.
	{table: "threat_alert_assets", column: "asset_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"alert_id"}}}},
	// Reopens the CI circuit breaker holds follow their repository; a hold the
	// kept repository already has for the same person, pull request and
	// commit is the same hold (the merged one is dropped, nothing is lost).
	{table: "ci_reopen_holds", column: "repository_asset_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{mergeColUserID, "pull_request", "commit_sha"}}}},
	// Detected technologies (RFC-112): the kept asset's row for a name wins.
	{table: "asset_technologies", column: "asset_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"name_key"}}}},
	// Package dependency edges follow their links (moved just above; a
	// duplicate link was dropped and its edges with it).
	{table: "asset_software_edges", column: "asset_id", tenantCol: "tenant_id", idCol: "ctid"},
	// VEX statements for one asset (RFC-070) follow it; a statement the kept
	// asset already has for the same subject wins. Findings that carried a
	// dropped statement lose it (ON DELETE SET NULL) and are re-decided on
	// the next ingest or statement change.
	{table: "vex_statements", column: "asset_id", tenantCol: "tenant_id", idCol: "id",
		keys: []mergeKey{{cols: []string{"vuln_id", "product_id", "versions", "version_range"}, nullSafe: []string{"version_range"}}}},
	// Per-source attribute values (RFC-069): the kept asset's own value of a
	// source wins; a merged asset's value from a source the kept one never
	// heard from moves.
	{table: "asset_attribute_sources", column: "asset_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"attribute", "source_kind", "source_name"}}}},
	// Per-source set elements (RFC-069): the kept asset's record of an
	// element from a source wins; others move.
	{table: "asset_attribute_set_elements", column: "asset_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"attribute", "source_kind", "source_name", "element"}}}},
	// Freshness of each attribute class (RFC-075): the kept asset's record of
	// a class wins; a class only a merged asset observed moves.
	{table: "asset_attribute_freshness", column: "asset_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"class"}}}},
	// One enrichment request per asset (RFC-075): the kept asset's request wins.
	{table: "asset_enrichment_requests", column: "asset_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{}}},
	// The assets a notice stands for, and those waiting for the next new-asset
	// notice: the kept asset's own entry wins.
	{table: "notification_assets", column: "asset_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"notification_id"}}}},
	{table: "new_asset_pending", column: "asset_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{}}},
	// One rescore-queue row per asset: the kept asset's row wins (its score
	// is recomputed once the merged findings move to it).
	{table: "asset_risk_queue", column: "asset_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{}}},
	// Same for the finding-priority queue: the moved findings queue the kept
	// asset themselves (asset_id trigger).
	{table: "finding_priority_queue", column: "asset_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{}}},
	// The path discovery ledger (one row per web origin): the kept origin's
	// row wins; a merged origin's row moves when the kept one has none, so
	// the per-origin request cap survives the merge.
	{table: "web_path_discovery_runs", column: "origin_asset_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{}}},
	{table: "business_unit_assets", column: "asset_id", tenantCol: "tenant_id", idCol: "id",
		keys: []mergeKey{{cols: []string{"business_unit_id"}}}},
	{table: "asset_group_members", column: "asset_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"asset_group_id"}}}},
	// A merged asset's exclusion from a group stays an exclusion for the kept
	// asset; the kept asset's own exclusion of the group wins.
	{table: "asset_group_exclusions", column: "asset_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"asset_group_id"}}}},
	// Membership history is an append-only record: the rows follow the kept
	// asset, no key can conflict.
	{table: "asset_group_member_history", column: "asset_id", tenantCol: "tenant_id"},
	{table: "asset_owners", column: "asset_id", idCol: "id",
		keys: []mergeKey{{cols: []string{mergeColUserID}}, {cols: []string{"group_id"}}}},
	{table: "user_accessible_assets", column: "asset_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{mergeColUserID}}}},
	// Explicit data-scope grants follow the asset: whoever could see a merged
	// asset by a grant sees the kept one.
	{table: "asset_access_grants", column: "asset_id", tenantCol: "tenant_id", idCol: "id",
		keys: []mergeKey{{cols: []string{mergeColUserID}}}},
	// Program provenance (RFC-065 §16.5) follows the asset; a program the
	// kept asset is already linked to keeps the kept link. The program
	// assignment pass derives system tags and program_only again.
	{table: "asset_program_links", column: "asset_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"program_id"}}}},
	// A program target (RFC-065 §16.8) follows the asset the same way.
	{table: "bounty_program_target_assets", column: "asset_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"program_id"}}}},
	{table: "business_service_assets", column: "asset_id", tenantCol: "tenant_id", idCol: "id",
		keys: []mergeKey{{cols: []string{"service_id", "dependency_type"}}}},
	{table: "compensating_control_assets", column: "asset_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"control_id"}}}},
	// One gate policy per repository: the kept repository keeps its own,
	// else it takes a merged one's.
	{table: "ci_gate_policies", column: "repository_asset_id", tenantCol: "tenant_id", idCol: "id",
		keys: []mergeKey{{}}},
	// One gate baseline per repository: the kept repository keeps its own
	// (the merged one's findings, now on the kept repository, count as new
	// until a baseline is recorded again), else it takes a merged one's
	// (its fingerprints follow by ON UPDATE CASCADE).
	{table: "ci_gate_baselines", column: "repository_asset_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{}}},
	// One expectation per repository: the kept repository keeps its own.
	{table: "ci_coverage_expectations", column: "repository_asset_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{}}},
	// One code scanning override per repository (RFC-091): the kept
	// repository keeps its own, else it takes a merged one's.
	{table: "code_scan_settings", column: "repository_asset_id", tenantCol: "tenant_id", idCol: "id",
		keys: []mergeKey{{}}},
	// The kept asset takes the merged assets' identifiers, so later reports
	// carrying them land on it. A strong identifier is unique per tenant and
	// so is never on both.
	{table: "asset_identifiers", column: "asset_id", tenantCol: "tenant_id", idCol: "id",
		keys: []mergeKey{{cols: []string{"kind", "value"}}}},
	// Attribution evidence (RFC-036): the kept asset takes every reason the
	// merged ones had; the same (rule, source) on both is one piece of
	// evidence, and the kept row keeps the earliest first sighting.
	{table: "easm_evidence", column: "asset_id", tenantCol: "tenant_id", idCol: "id",
		keys: []mergeKey{{cols: []string{"rule", "source"}}}},
	// Coverage ledger (RFC-093): the kept asset's own row of a capability
	// and vantage wins; a merged asset's row for a pair the kept one lacks
	// moves.
	{table: "asset_coverage", column: "asset_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"capability", "vantage"}}}},
	// Asset liveness (docs/architecture/asset-liveness.md): one row per
	// asset; the kept asset's evidence wins, a merged asset's row moves only
	// when the kept one has none.
	{table: "asset_liveness", column: "asset_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{}}},
	// Scan stage chaining (research/27 P0-3): what a step produced follows
	// the asset (one row per step run and asset), and a run's target
	// provenance names the kept asset.
	{table: "scan_step_outputs", column: "asset_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"scan_run_step_id"}}}},
	{table: "scan_run_targets", column: "asset_id", tenantCol: "tenant_id"},
	{table: "scan_run_targets", column: "parent_asset_id", tenantCol: "tenant_id"},
	// Compliance check state (docs/architecture/compliance-checks.md): the
	// kept asset's state of a control wins; a merged asset's state moves
	// when the kept one has none. The history of every control moves whole
	// (nothing is lost, a dropped state's rows keep their control).
	{table: "compliance_check_states", column: "asset_id", tenantCol: "tenant_id", idCol: "id",
		keys: []mergeKey{{cols: []string{"benchmark_key", "control_id"}}}},
	{table: "compliance_check_results", column: "asset_id", tenantCol: "tenant_id"},
	// Exploration (docs/architecture/exploration.md): a lead about a merged
	// asset is about the kept one; a link to a merged asset names the kept
	// one, and a lead's link the kept asset already has is dropped (one
	// link per lead, relation and asset).
	{table: "exploration_leads", column: "subject_asset_id", tenantCol: "tenant_id"},
	{table: "exploration_links", column: "asset_id", tenantCol: "tenant_id", idCol: "id",
		keys: []mergeKey{{cols: []string{"lead_id", "rel"}}}},
}

// assetMergeEdgeRefs are directed edges between two assets. An edge between
// the kept asset and a merged one (or two merged ones) would become a loop,
// so it is dropped before the endpoints are moved.
var assetMergeEdgeRefs = []string{"asset_relationships", "relationship_suggestions"}

// assetMergeSpecialRefs are handled by dedicated code in mergeAssetReferences.
var assetMergeSpecialRefs = map[string]string{
	"asset_state_history.asset_id":             "immutable (UPDATE is refused): copied onto the kept asset with the merged asset named in its metadata; the originals go with the merged asset",
	"asset_aliases.asset_id":                   "aliases of a merged asset now name the kept asset; the merged asset's own id becomes a new alias",
	"asset_package_lists.asset_id":             "each source's list times move, newest value first; a complete list whose packages do not all come along loses its proof (software_package_lists.go)",
	"assets.parent_id":                         "children move to the kept asset",
	"asset_repositories.asset_id":              "copied to the kept asset when it has none; branches move",
	"asset_relationships.source_asset_id":      "edge",
	"asset_relationships.target_asset_id":      "edge",
	"relationship_suggestions.source_asset_id": "edge",
	"relationship_suggestions.target_asset_id": "edge",
	"pentest_campaigns.asset_ids":              "array: merged ids replaced by the kept id",
	"dash_asset_state.asset_id":                "derived dashboard facts: the merged asset's are deleted and the kept asset is marked for a recompute",
	"dash_asset_day.asset_id":                  "derived dashboard facts: the merged asset's are deleted and the kept asset is marked for a recompute",
	"dash_asset_rank.asset_id":                 "derived dashboard facts: the merged asset's are deleted and the kept asset is marked for a recompute",
	"dash_dirty_assets.asset_id":               "the merged asset's change marks are deleted; the kept asset is marked",
	"asset_owner_confirmations.asset_id":       "the kept asset keeps its own confirmation; a merged asset's row goes with it, and every answer stays in the audit log",
	"asset_health_facts.asset_id":              "derived health facts: a merged asset is no longer tracked, so the next health refresh drops its row (the list filter re-checks the live asset meanwhile); the kept asset's row is recomputed by the same refresh",
	"dash_dirty_parked.asset_id":               "the merged asset's parked entry is deleted with its change marks; the kept asset is marked",
	"compliance_posture.asset_id":              "derived compliance posture: the merged asset's rows are deleted and the kept asset is marked for a recompute",
	"asset_dedup_review.keep_asset_id":         "other pending reviews about a merged asset are dropped",
	"asset_dedup_review.merge_asset_ids":       "other pending reviews about a merged asset are dropped",
	"asset_attributions.asset_id":              "the kept asset keeps the most recent human decision of any merged asset; automatic records of merged assets are dropped (the moved evidence re-derives them)",
	"asset_domain_memberships.asset_id":        "derived: the merged asset's rows are deleted and the kept asset is queued so the worker recomputes its rows",
	"asset_domain_queue.asset_id":              "the merged asset's queue rows are deleted and the kept asset is queued",
	"asset_ports.asset_id":                     "derived: the merged asset's rows are deleted and the kept asset is queued so the worker recomputes its rows",
	"asset_ports.port_asset_id":                "derived: rows naming a merged port asset are deleted; the kept asset is queued and recomputed",
	"asset_port_queue.asset_id":                "the merged asset's queue rows are deleted and the kept asset is queued",
	"asset_ip_addresses.asset_id":              "derived: the merged asset's addresses are deleted and the kept asset's are recomputed from its row",
	"asset_attributions.follows_host_id":       "children of a merged host follow the kept asset (the kept asset itself follows nobody it absorbed)",
}

// assetMergeLeftAlone are references a merge deliberately does not move.
var assetMergeLeftAlone = map[string]string{
	"asset_risk_requests.asset_id":               "a request names the merged asset's own previous values and cannot apply to the kept asset; it is removed with the merged asset (ON DELETE CASCADE)",
	"asset_deleted_links.asset_id":               "rows of a soft-deleted asset, and a merge takes live assets only (checkMergeTenant): a merged asset has none; those of its deleted neighbors name the kept asset (repointNonFKRefs)",
	"asset_merge_log.kept_asset_id":              "the merge record itself",
	"asset_merge_log.merged_asset_id":            "the merge record itself",
	"asset_canonical_changes.asset_id":           "journal of the CTIS 2.0 name migration: names the asset as it was, kept as history",
	"asset_canonical_changes.kept_asset_id":      "journal of the CTIS 2.0 name migration: the asset a merge kept, kept as history",
	"ctem_cycle_scope_snapshots.asset_id":        "historical snapshot of a closed scope",
	"ingest_reports.touched_asset_ids":           "historical record of one report",
	"ingest_receipt_items.asset_id":              "historical record of what one receipt did with an item; it names the asset as it was at ingest and is not part of the asset's live data",
	"collector_assets.asset_id":                  "a collector source's authority covers only the asset it created: a merge never hands it the kept asset, so the merged asset's rows go with it",
	"provider_address_move_items.asset_id":       "journal of the provider-address move: names the address as it was, kept as history; a restore of a merged address reports it as changed",
	"asset_technology_backfill_removed.asset_id": "audit record of a link the technology backfill deleted; it describes the asset as it was and is not part of the asset's live data",
	"asset_resolution.asset_id":                  "a merged name's resolution state goes with it; the kept name keeps its own and the next resolution checks it again",
	"asset_wildcard_dns.asset_id":                "a merged name's wildcard-only mark goes with it; the kept name keeps its own and the next filtered resolution marks it again",
	"exposures.asset_id":                         "old table nothing writes: migration copy_old_exposures copied its rows to exposure_events, which move; the original goes with the merged asset (ON DELETE CASCADE)",
	"easm_posture_assets.asset_id":               "derived posture facts: rebuilt on the next posture refresh, and reads skip assets that no longer exist",
}

// mergeAssetReferences moves everything that references mergeIDs onto keepID.
// It runs inside the merge transaction, before the merged assets are deleted.
func mergeAssetReferences(ctx context.Context, tx *sql.Tx, tenantID, reviewID, keepID string, mergeIDs []string) error {
	// A merge re-keys every child row of the merged assets; a large asset can outlast the role limit.
	if err := setLocalStatementTimeout(ctx, tx, timeoutHeavy); err != nil {
		return err
	}
	if err := checkMergeTenant(ctx, tx, tenantID, keepID, mergeIDs); err != nil {
		return err
	}
	// The merged assets' own rows fold into the kept row and their ids become
	// aliases of it (asset_merge_fold.go), before anything moves or is deleted.
	if err := foldMergedAssets(ctx, tx, tenantID, keepID, mergeIDs); err != nil {
		return err
	}
	// Findings first, while they still sit on the merged assets: re-key them for
	// the kept asset and fold duplicates into one survivor (never a delete).
	if err := rekeyMergedFindings(ctx, tx, tenantID, keepID, mergeIDs); err != nil {
		return err
	}
	// Branches first: their components and findings are moved below by asset.
	if err := mergeRepositoryExtension(ctx, tx, tenantID, keepID, mergeIDs); err != nil {
		return err
	}
	if err := mergeAttribution(ctx, tx, tenantID, keepID, mergeIDs); err != nil {
		return err
	}
	// Exposure events embed the asset id in their fingerprint: re-key them for
	// the kept asset before they move, folding duplicates into one event.
	if err := rekeyMergedExposures(ctx, tx, tenantID, keepID, mergeIDs); err != nil {
		return err
	}
	if err := mergePackageLists(ctx, tx, tenantID, keepID, mergeIDs); err != nil {
		return err
	}
	for _, ref := range assetMergeRefs {
		if err := repointRef(ctx, tx, ref, keepID, mergeIDs, tenantID); err != nil {
			return err
		}
	}
	for _, table := range assetMergeEdgeRefs {
		if err := repointEdges(ctx, tx, table, keepID, mergeIDs, tenantID); err != nil {
			return err
		}
	}
	if err := repointNonFKRefs(ctx, tx, tenantID, reviewID, keepID, mergeIDs); err != nil {
		return err
	}
	// The per-source records have moved: decide criticality, owner, exposure
	// and data classification again (a person's edit wins).
	if err := resolveMergedAttributes(ctx, tx, tenantID, keepID); err != nil {
		return err
	}
	if err := mergeDomainMembership(ctx, tx, tenantID, keepID, mergeIDs); err != nil {
		return err
	}
	if err := mergeAssetPorts(ctx, tx, tenantID, keepID, mergeIDs); err != nil {
		return err
	}
	if err := mergeAssetAddresses(ctx, tx, tenantID, keepID, mergeIDs); err != nil {
		return err
	}
	return mergeDashboardFacts(ctx, tx, tenantID, keepID, mergeIDs)
}

// mergeDomainMembership drops the merged assets' domain memberships and queue
// rows (derived data, recomputed by the asset-domain-membership worker) and
// queues the kept asset, which now holds the merged assets' edges.
func mergeDomainMembership(ctx context.Context, tx *sql.Tx, tenantID, keepID string, mergeIDs []string) error {
	for _, table := range []string{"asset_domain_memberships", "asset_domain_queue"} {
		//nolint:gosec // G201: table names come from the fixed list above.
		q := fmt.Sprintf(`DELETE FROM %s WHERE tenant_id = $1 AND asset_id = ANY($2)`, table)
		if _, err := tx.ExecContext(ctx, q, tenantID, pq.Array(mergeIDs)); err != nil {
			return fmt.Errorf("merge domain membership (%s): %w", table, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO asset_domain_queue (asset_id, tenant_id) VALUES ($1, $2)
		ON CONFLICT (asset_id) DO NOTHING`, keepID, tenantID); err != nil {
		return fmt.Errorf("queue kept asset for domain membership: %w", err)
	}
	return nil
}

// mergeAssetPorts drops the merged assets' open port rows (as the asset or
// as the port) and queue rows, derived data the asset-ports worker
// recomputes, and queues the kept asset, which now holds their edges.
func mergeAssetPorts(ctx context.Context, tx *sql.Tx, tenantID, keepID string, mergeIDs []string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM asset_ports WHERE tenant_id = $1 AND (asset_id = ANY($2) OR port_asset_id = ANY($2))`,
		tenantID, pq.Array(mergeIDs)); err != nil {
		return fmt.Errorf("merge asset ports: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM asset_port_queue WHERE tenant_id = $1 AND asset_id = ANY($2)`,
		tenantID, pq.Array(mergeIDs)); err != nil {
		return fmt.Errorf("merge asset ports queue: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO asset_port_queue (asset_id, tenant_id) VALUES ($1, $2)
		ON CONFLICT (asset_id) DO NOTHING`, keepID, tenantID); err != nil {
		return fmt.Errorf("queue kept asset for asset ports: %w", err)
	}
	return nil
}

// mergeAssetAddresses drops the merged assets' addresses (derived from their
// rows, docs/architecture/asset-addresses.md) and recomputes the kept
// asset's from its current row; a later change of its properties is kept in
// step by the trigger on assets.
func mergeAssetAddresses(ctx context.Context, tx *sql.Tx, tenantID, keepID string, mergeIDs []string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM asset_ip_addresses WHERE tenant_id = $1 AND (asset_id = ANY($2) OR asset_id = $3)`,
		tenantID, pq.Array(mergeIDs), keepID); err != nil {
		return fmt.Errorf("merge asset addresses: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO asset_ip_addresses (tenant_id, asset_id, addr)
		SELECT a.tenant_id, a.id, r.addr FROM assets a
		CROSS JOIN LATERAL public.asset_recorded_addresses(a.asset_type, a.name, a.properties) AS r(addr)
		WHERE a.tenant_id = $1 AND a.id = $2 AND a.deleted_at IS NULL
		ON CONFLICT DO NOTHING`, tenantID, keepID); err != nil {
		return fmt.Errorf("recompute kept asset addresses: %w", err)
	}
	return nil
}

// mergeDashboardFacts drops the merged assets' dashboard facts and change
// marks (derived data, keyed by asset) and marks the kept asset, so the facts
// loop recomputes it from the findings it received. Runs last: moving the
// findings above marked the merged assets too.
func mergeDashboardFacts(ctx context.Context, tx *sql.Tx, tenantID, keepID string, mergeIDs []string) error {
	for _, table := range []string{"dash_asset_state", "dash_asset_day", "dash_asset_rank", "dash_dirty_assets", "dash_dirty_parked", "compliance_posture"} {
		//nolint:gosec // G201: table names come from the fixed list above.
		q := fmt.Sprintf(`DELETE FROM %s WHERE tenant_id = $1 AND asset_id = ANY($2)`, table)
		if _, err := tx.ExecContext(ctx, q, tenantID, pq.Array(mergeIDs)); err != nil {
			return fmt.Errorf("merge dashboard facts (%s): %w", table, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `SELECT dash_mark_asset($1, $2, 1::smallint)`, tenantID, keepID); err != nil {
		return fmt.Errorf("mark kept asset for dashboard facts: %w", err)
	}
	return nil
}

// checkMergeTenant refuses a merge whose assets are not all in the tenant.
// Tables without a tenant column are scoped by these ids alone.
func checkMergeTenant(ctx context.Context, tx *sql.Tx, tenantID, keepID string, mergeIDs []string) error {
	all := append([]string{keepID}, mergeIDs...)
	var n int
	if err := tx.QueryRowContext(ctx,
		`SELECT count(*) FROM assets WHERE tenant_id = $1 AND id = ANY($2) AND deleted_at IS NULL`,
		tenantID, pq.Array(all)).Scan(&n); err != nil {
		return fmt.Errorf("check merge assets: %w", err)
	}
	if n != len(uniqueStrings(all)) {
		return fmt.Errorf("merge assets are missing or not in this tenant (%d of %d found)", n, len(all))
	}
	return nil
}

func uniqueStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func repointRef(ctx context.Context, tx *sql.Tx, ref mergeRef, keepID string, mergeIDs []string, tenantID string) error {
	for _, k := range ref.keys {
		if err := dropConflicts(ctx, tx, ref, k, keepID, mergeIDs, tenantID); err != nil {
			return err
		}
	}
	args := []any{keepID, pq.Array(mergeIDs)}
	scope := ""
	if ref.tenantCol != "" {
		scope = fmt.Sprintf(" AND %s = $3", ref.tenantCol)
		args = append(args, tenantID)
	}
	//nolint:gosec // G201: identifiers come from the fixed assetMergeRefs list, never user input.
	q := fmt.Sprintf(`UPDATE %[1]s SET %[2]s = $1 WHERE %[2]s = ANY($2)%[3]s`, ref.table, ref.column, scope)
	if _, err := tx.ExecContext(ctx, q, args...); err != nil {
		return fmt.Errorf("move %s.%s: %w", ref.table, ref.column, err)
	}
	return nil
}

// keyMatch is the SQL predicate "rows a and b have the same key".
func keyMatch(k mergeKey, a, b string) string {
	parts := make([]string, 0, len(k.cols)+len(k.nullSafe)+1)
	for _, c := range k.cols {
		parts = append(parts, fmt.Sprintf("%s.%s = %s.%s", a, c, b, c))
	}
	for _, c := range k.nullSafe {
		parts = append(parts, fmt.Sprintf("%s.%s IS NOT DISTINCT FROM %s.%s", a, c, b, c))
	}
	if len(parts) == 0 {
		return "TRUE"
	}
	return strings.Join(parts, " AND ")
}

// dropConflicts deletes the merged rows that would collide on key k once
// moved: those whose key the kept asset already has, then all but the lowest
// idCol among merged rows sharing a key. The kept asset's row wins.
func dropConflicts(ctx context.Context, tx *sql.Tx, ref mergeRef, k mergeKey, keepID string, mergeIDs []string, tenantID string) error {
	merge := pq.Array(mergeIDs)
	var mT, kT string
	args := []any{keepID, merge}
	if ref.tenantCol != "" {
		mT = fmt.Sprintf(" AND m.%s = $3", ref.tenantCol)
		kT = fmt.Sprintf(" AND k.%s = $3", ref.tenantCol)
		args = append(args, tenantID)
	}
	//nolint:gosec // G201: identifiers come from the fixed assetMergeRefs list, never user input.
	q1 := fmt.Sprintf(`DELETE FROM %[1]s m WHERE m.%[2]s = ANY($2)%[3]s
		AND EXISTS (SELECT 1 FROM %[1]s k WHERE k.%[2]s = $1%[4]s AND %[5]s)`,
		ref.table, ref.column, mT, kT, keyMatch(k, "k", "m"))
	if _, err := tx.ExecContext(ctx, q1, args...); err != nil {
		return fmt.Errorf("dedup %s vs kept asset: %w", ref.table, err)
	}

	var mT2, bT string
	args2 := []any{merge}
	if ref.tenantCol != "" {
		mT2 = fmt.Sprintf(" AND m.%s = $2", ref.tenantCol)
		bT = fmt.Sprintf(" AND b.%s = $2", ref.tenantCol)
		args2 = append(args2, tenantID)
	}
	//nolint:gosec // G201: identifiers come from the fixed assetMergeRefs list, never user input.
	q2 := fmt.Sprintf(`DELETE FROM %[1]s m WHERE m.%[2]s = ANY($1)%[3]s
		AND EXISTS (SELECT 1 FROM %[1]s b WHERE b.%[2]s = ANY($1)%[5]s AND %[4]s AND b.%[6]s < m.%[6]s)`,
		ref.table, ref.column, mT2, keyMatch(k, "b", "m"), bT, ref.idCol)
	if _, err := tx.ExecContext(ctx, q2, args2...); err != nil {
		return fmt.Errorf("dedup %s among merged assets: %w", ref.table, err)
	}
	return nil
}

// repointEdges moves directed edges (UNIQUE tenant, source, target, type).
func repointEdges(ctx context.Context, tx *sql.Tx, table, keepID string, mergeIDs []string, tenantID string) error {
	//nolint:gosec // G201: table comes from the fixed assetMergeEdgeRefs list.
	loops := fmt.Sprintf(`DELETE FROM %s WHERE tenant_id = $3 AND (
		(source_asset_id = ANY($2) AND target_asset_id = $1) OR
		(source_asset_id = $1 AND target_asset_id = ANY($2)) OR
		(source_asset_id = ANY($2) AND target_asset_id = ANY($2)))`, table)
	if _, err := tx.ExecContext(ctx, loops, keepID, pq.Array(mergeIDs), tenantID); err != nil {
		return fmt.Errorf("drop %s loops: %w", table, err)
	}
	for _, end := range []struct{ column, other string }{
		{"source_asset_id", "target_asset_id"},
		{"target_asset_id", "source_asset_id"},
	} {
		ref := mergeRef{table: table, column: end.column, tenantCol: "tenant_id", idCol: "id",
			keys: []mergeKey{{cols: []string{end.other, "relationship_type"}}}}
		if err := repointRef(ctx, tx, ref, keepID, mergeIDs, tenantID); err != nil {
			return err
		}
	}
	return nil
}

// mergeRepositoryExtension keeps the repository data of merged repository
// assets. asset_repositories is keyed by asset_id and referenced by
// repository_branches without ON UPDATE CASCADE, so the row cannot be moved:
// the kept asset gets a copy when it has none, branches are moved to it, and
// a branch whose name the kept repository already has hands its findings,
// branch occurrences and components to that branch first.
func mergeRepositoryExtension(ctx context.Context, tx *sql.Tx, tenantID, keepID string, mergeIDs []string) error {
	merge := pq.Array(mergeIDs)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO asset_repositories
		SELECT (jsonb_populate_record(NULL::asset_repositories, to_jsonb(r) || jsonb_build_object('asset_id', $1::uuid))).*
		FROM asset_repositories r
		WHERE r.asset_id = ANY($2)
		  AND NOT EXISTS (SELECT 1 FROM asset_repositories k WHERE k.asset_id = $1)
		ORDER BY r.asset_id
		LIMIT 1`, keepID, merge); err != nil {
		return fmt.Errorf("copy repository extension: %w", err)
	}

	// Same-name branches: move what hangs off the merged branch, then drop it.
	pairs, err := collidingBranches(ctx, tx, keepID, merge)
	if err != nil {
		return err
	}

	branchRefs := []mergeRef{
		{table: "findings", column: "branch_id", tenantCol: "tenant_id"},
		{table: "finding_branch_occurrences", column: "branch_id", tenantCol: "tenant_id", idCol: "id",
			keys: []mergeKey{{cols: []string{"finding_id"}}}},
	}
	for _, p := range pairs {
		for _, ref := range branchRefs {
			if err := repointRef(ctx, tx, ref, p.to, []string{p.from}, tenantID); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM repository_branches WHERE id = $1`, p.from); err != nil {
			return fmt.Errorf("drop merged branch: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE repository_branches SET repository_id = $1 WHERE repository_id = ANY($2)`,
		keepID, merge); err != nil {
		// No asset_repositories row for the kept asset means no merged asset
		// had one either, so there is nothing to move.
		return fmt.Errorf("move branches: %w", err)
	}
	return nil
}

type branchPair struct{ from, to string }

// collidingBranches pairs each merged-repository branch with the kept
// repository's branch of the same name.
func collidingBranches(ctx context.Context, tx *sql.Tx, keepID string, merge any) ([]branchPair, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT m.id, k.id FROM repository_branches m
		JOIN repository_branches k ON k.repository_id = $1 AND k.name = m.name
		WHERE m.repository_id = ANY($2)`, keepID, merge)
	if err != nil {
		return nil, fmt.Errorf("list colliding branches: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var pairs []branchPair
	for rows.Next() {
		var p branchPair
		if err := rows.Scan(&p.from, &p.to); err != nil {
			return nil, fmt.Errorf("scan branch pair: %w", err)
		}
		pairs = append(pairs, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate branch pairs: %w", err)
	}
	return pairs, nil
}

// repointNonFKRefs moves references that are not foreign keys: child assets,
// asset-id arrays, and other pending dedup reviews.
func repointNonFKRefs(ctx context.Context, tx *sql.Tx, tenantID, reviewID, keepID string, mergeIDs []string) error {
	merge := pq.Array(mergeIDs)
	stmts := []struct{ what, q string }{
		// A merged asset that was the kept asset's parent leaves it parentless
		// rather than its own parent.
		{"kept asset parent", `UPDATE assets SET parent_id = NULL
			WHERE id = $1 AND tenant_id = $3 AND parent_id = ANY($2)`},
		{"child assets", `UPDATE assets SET parent_id = $1
			WHERE tenant_id = $3 AND parent_id = ANY($2) AND id <> $1 AND NOT (id = ANY($2))`},
		{"pentest campaign assets", `UPDATE pentest_campaigns SET asset_ids = ARRAY(
				SELECT DISTINCT CASE WHEN a = ANY($2) THEN $1::uuid ELSE a END FROM unnest(asset_ids) AS a)
			WHERE tenant_id = $3 AND asset_ids && $2::uuid[]`},
		// What a deleted neighbor was linked to, kept for its restore: the
		// link leads to the kept asset when the neighbor comes back.
		{"kept links of deleted assets", `UPDATE asset_deleted_links SET row_data = row_data
				|| CASE WHEN (row_data->>'source_asset_id')::uuid = ANY($2::uuid[]) THEN jsonb_build_object('source_asset_id', $1::uuid) ELSE '{}' END
				|| CASE WHEN (row_data->>'target_asset_id')::uuid = ANY($2::uuid[]) THEN jsonb_build_object('target_asset_id', $1::uuid) ELSE '{}' END
			WHERE tenant_id = $3 AND kind IN ('asset_relationships', 'relationship_suggestions')
			  AND ((row_data->>'source_asset_id')::uuid = ANY($2::uuid[]) OR (row_data->>'target_asset_id')::uuid = ANY($2::uuid[]))`},
		{"kept children of deleted assets", `UPDATE asset_deleted_links SET row_data = jsonb_build_object('id', $1::uuid)
			WHERE tenant_id = $3 AND kind = '` + deletedChildKind + `' AND (row_data->>'id')::uuid = ANY($2::uuid[])`},
	}
	for _, s := range stmts {
		if _, err := tx.ExecContext(ctx, s.q, keepID, merge, tenantID); err != nil {
			return fmt.Errorf("move %s: %w", s.what, err)
		}
	}
	// Other pending reviews about a merged asset were computed from assets
	// that no longer exist. Ingest proposes them again if the duplicates are
	// still there; approving a stale one would merge the wrong set.
	if _, err := tx.ExecContext(ctx, `DELETE FROM asset_dedup_review
		WHERE tenant_id = $2 AND status = 'pending' AND id <> $3
		  AND (keep_asset_id = ANY($1) OR merge_asset_ids && $1::uuid[])`,
		merge, tenantID, reviewID); err != nil {
		return fmt.Errorf("drop stale pending reviews: %w", err)
	}
	return nil
}

// mergeAttribution settles the attribution record (one per asset) before the
// merged assets are deleted, which would cascade their records away:
//
//   - a person's decision is never lost to a merge: of all human decisions
//     on the kept and merged assets, the most recent one ends up on the kept
//     asset (older ones remain in the audit log);
//   - without any human decision, the kept asset keeps its own record (or
//     none: a legacy asset counts as confirmed and must not be demoted by a
//     merged asset's needs_review), and merged assets' automatic records are
//     dropped — their evidence moves to the kept asset, and the next
//     collector run re-derives the state from it.
//
// It also folds the earliest first sighting of duplicate evidence into the
// kept asset's row before repointRef drops the duplicate.
func mergeAttribution(ctx context.Context, tx *sql.Tx, tenantID, keepID string, mergeIDs []string) error {
	merge := pq.Array(mergeIDs)
	var winner sql.NullString
	err := tx.QueryRowContext(ctx, `
		SELECT asset_id FROM asset_attributions
		WHERE tenant_id = $3 AND decided_at IS NOT NULL AND (asset_id = $1 OR asset_id = ANY($2))
		ORDER BY decided_at DESC, (asset_id = $1) DESC
		LIMIT 1`, keepID, merge, tenantID).Scan(&winner)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("pick attribution decision: %w", err)
	}
	if winner.Valid && winner.String != keepID {
		if _, err := tx.ExecContext(ctx, `DELETE FROM asset_attributions WHERE asset_id = $1 AND tenant_id = $2`,
			keepID, tenantID); err != nil {
			return fmt.Errorf("replace kept attribution: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE asset_attributions SET asset_id = $1, updated_at = now()
			WHERE asset_id = $2 AND tenant_id = $3`, keepID, winner.String, tenantID); err != nil {
			return fmt.Errorf("move attribution decision: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM asset_attributions WHERE tenant_id = $2 AND asset_id = ANY($1)`,
		merge, tenantID); err != nil {
		return fmt.Errorf("drop merged attribution: %w", err)
	}
	// Children of a merged host follow the kept asset; the kept asset stops
	// following an asset it absorbed (a record never follows itself).
	if _, err := tx.ExecContext(ctx, `
		UPDATE asset_attributions SET
			follows_host_id = CASE WHEN asset_id = $1::uuid THEN NULL ELSE $1::uuid END,
			updated_at = now()
		WHERE tenant_id = $3 AND follows_host_id = ANY($2::uuid[])`,
		keepID, merge, tenantID); err != nil {
		return fmt.Errorf("move children of merged hosts: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE easm_evidence k SET
			first_observed_at = LEAST(k.first_observed_at, m.first_seen),
			last_observed_at  = GREATEST(k.last_observed_at, m.last_seen)
		FROM (SELECT rule, source, min(first_observed_at) AS first_seen, max(last_observed_at) AS last_seen
		      FROM easm_evidence WHERE tenant_id = $3 AND asset_id = ANY($2) GROUP BY rule, source) m
		WHERE k.asset_id = $1 AND k.tenant_id = $3 AND k.rule = m.rule AND k.source = m.source`,
		keepID, merge, tenantID); err != nil {
		return fmt.Errorf("fold duplicate evidence: %w", err)
	}
	return nil
}

// AssetMergeReferenceHandling returns "table.column" -> how a merge treats
// it, for every asset reference the merge knows about. The schema-coverage
// test compares it with the migrated schema.
func AssetMergeReferenceHandling() map[string]string {
	out := make(map[string]string, len(assetMergeRefs)+len(assetMergeSpecialRefs)+len(assetMergeLeftAlone))
	for _, r := range assetMergeRefs {
		if len(r.keys) == 0 {
			out[r.table+"."+r.column] = "moved"
		} else {
			out[r.table+"."+r.column] = "moved; rows whose unique key the kept asset already has are dropped"
		}
	}
	for k, v := range assetMergeSpecialRefs {
		out[k] = v
	}
	for k, v := range assetMergeLeftAlone {
		out[k] = "left alone: " + v
	}
	return out
}
