package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// What a merge keeps (docs/architecture/assets.md, "Merging assets").
//
// Every child row of a merged asset already moves to the kept asset
// (asset_merge_plan.go). This file folds the merged asset's own row into the
// kept row and records it, so a merge never loses what the merged asset knew:
//
//   - sets (tags, compliance scope, properties lists) are united;
//   - properties are deep-merged, the kept asset's value winning a clash;
//   - a field the kept row leaves empty takes the merged asset's value;
//   - a flag or level takes the stronger of the two;
//   - criticality, owner, exposure and data classification are decided by the
//     tenant's reconciliation policy over the per-source records, which move
//     with the asset, so a person's edit wins; with no source record the
//     stronger value is kept;
//   - state history is copied onto the kept asset;
//   - the merged asset's whole row, its source records, its owners and every
//     value the one row could not hold together are stored in asset_aliases,
//     and its id keeps resolving to the kept asset.
//
// All of it runs in the caller's transaction and every query names the tenant.

// foldRow is the part of an asset row the fold reads.
type foldRow struct {
	id                                  string
	tags, compliance                    []string
	props                               map[string]any
	description, classification         sql.NullString
	dataClass, environment, subType     sql.NullString
	ownerRef, notes, regOwner           sql.NullString
	impactC, impactI, impactA           sql.NullString
	score                               sql.NullFloat64
	pii, phi, internet, crown, override bool
	firstSeen, lastSeen                 time.Time
	discovered, paused                  sql.NullTime
	criticality, exposure               string
}

const foldColumns = `id, tags, compliance_scope, properties, description, classification, data_classification,
	environment, sub_type, owner_ref, business_impact_notes, regulatory_owner_id::text,
	impact_confidentiality, impact_integrity, impact_availability, business_impact_score,
	COALESCE(pii_data_exposed, false), COALESCE(phi_data_exposed, false), COALESCE(is_internet_accessible, false),
	is_crown_jewel, manual_status_override, first_seen, last_seen, discovered_at, lifecycle_paused_until,
	criticality, exposure`

func scanFoldRow(sc interface{ Scan(...any) error }) (foldRow, error) {
	var (
		r         foldRow
		tags, cmp pq.StringArray
		props     []byte
	)
	if err := sc.Scan(&r.id, &tags, &cmp, &props, &r.description, &r.classification, &r.dataClass,
		&r.environment, &r.subType, &r.ownerRef, &r.notes, &r.regOwner,
		&r.impactC, &r.impactI, &r.impactA, &r.score,
		&r.pii, &r.phi, &r.internet, &r.crown, &r.override, &r.firstSeen, &r.lastSeen, &r.discovered, &r.paused,
		&r.criticality, &r.exposure); err != nil {
		return r, err
	}
	r.tags, r.compliance = tags, cmp
	r.props = map[string]any{}
	if len(props) > 0 {
		if err := json.Unmarshal(props, &r.props); err != nil || r.props == nil {
			r.props = map[string]any{}
		}
	}
	return r, nil
}

// foldMergedAssets folds the merged assets' rows into the kept row and stores
// their aliases. It runs before the merged assets' children move.
func foldMergedAssets(ctx context.Context, tx *sql.Tx, tenantID, keepID string, mergeIDs []string) error {
	// Lock the rows in id order so two merges cannot deadlock.
	all := uniqueStrings(append([]string{keepID}, mergeIDs...))
	sort.Strings(all)
	rows, err := tx.QueryContext(ctx, `SELECT `+foldColumns+` FROM assets
		WHERE tenant_id = $1 AND id = ANY($2::uuid[]) ORDER BY id FOR UPDATE`, tenantID, pq.Array(all))
	if err != nil {
		return fmt.Errorf("read assets to fold: %w", err)
	}
	byID, err := readFoldRows(rows)
	if err != nil {
		return err
	}
	keep, ok := byID[keepID]
	if !ok {
		return fmt.Errorf("fold: kept asset not found in this tenant")
	}

	// An alias of an asset merged earlier into one of these now names the kept
	// asset (before the delete cascades them away).
	if _, err := tx.ExecContext(ctx, `UPDATE asset_aliases SET asset_id = $2
		WHERE tenant_id = $1 AND asset_id = ANY($3::uuid[])`, tenantID, keepID, pq.Array(mergeIDs)); err != nil {
		return fmt.Errorf("re-point aliases: %w", err)
	}

	for _, id := range mergeIDs {
		m, ok := byID[id]
		if !ok || id == keepID {
			continue
		}
		conflicts := foldInto(&keep, m)
		cj, _ := json.Marshal(conflicts)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO asset_aliases (tenant_id, alias_id, asset_id, alias_name, snapshot, conflicts)
			SELECT a.tenant_id, a.id, $2, a.name,
			       to_jsonb(a) || jsonb_build_object(
			         'attribute_sources', COALESCE((SELECT jsonb_agg(to_jsonb(s)) FROM asset_attribute_sources s
			             WHERE s.tenant_id = a.tenant_id AND s.asset_id = a.id), '[]'::jsonb),
			         'owners', COALESCE((SELECT jsonb_agg(to_jsonb(o)) FROM asset_owners o
			             WHERE o.asset_id = a.id), '[]'::jsonb)),
			       $4::jsonb
			  FROM assets a WHERE a.tenant_id = $1 AND a.id = $3
			ON CONFLICT (tenant_id, alias_id) DO UPDATE
			   SET asset_id = EXCLUDED.asset_id, snapshot = EXCLUDED.snapshot, conflicts = EXCLUDED.conflicts, merged_at = now()`,
			tenantID, keepID, id, string(cj)); err != nil {
			return fmt.Errorf("store alias: %w", err)
		}
	}

	props, err := json.Marshal(keep.props)
	if err != nil {
		return fmt.Errorf("fold properties: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE assets SET
		  tags = $3::text[], compliance_scope = $4::text[], properties = $5::jsonb,
		  description = $6, classification = $7, data_classification = $8, environment = $9, sub_type = $10,
		  owner_ref = $11, business_impact_notes = $12, regulatory_owner_id = $13::uuid,
		  impact_confidentiality = $14, impact_integrity = $15, impact_availability = $16,
		  business_impact_score = $17, pii_data_exposed = $18, phi_data_exposed = $19,
		  is_internet_accessible = $20, is_crown_jewel = $21, manual_status_override = $22,
		  first_seen = $23, last_seen = $24, discovered_at = $25, lifecycle_paused_until = $26,
		  criticality = $27, exposure = $28, updated_at = now()
		WHERE tenant_id = $1 AND id = $2`,
		tenantID, keepID, pq.Array(keep.tags), pq.Array(keep.compliance), string(props),
		keep.description, keep.classification, keep.dataClass, keep.environment, keep.subType,
		keep.ownerRef, keep.notes, keep.regOwner,
		keep.impactC, keep.impactI, keep.impactA, keep.score,
		keep.pii, keep.phi, keep.internet, keep.crown, keep.override,
		keep.firstSeen, keep.lastSeen, keep.discovered, keep.paused,
		keep.criticality, keep.exposure); err != nil {
		return fmt.Errorf("fold assets: %w", err)
	}

	// State history is immutable (UPDATE is refused), so it is copied onto the
	// kept asset with the merged asset named in the metadata; the originals go
	// with the merged row.
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO asset_state_history (tenant_id, asset_id, change_type, field, old_value, new_value, reason,
		                                 metadata, source, changed_by, changed_at, created_at)
		SELECT h.tenant_id, $2, h.change_type, h.field, h.old_value, h.new_value, h.reason,
		       COALESCE(h.metadata, '{}'::jsonb) || jsonb_build_object('merged_from_asset_id', h.asset_id::text),
		       h.source, h.changed_by, h.changed_at, h.created_at
		  FROM asset_state_history h
		 WHERE h.tenant_id = $1 AND h.asset_id = ANY($3::uuid[])`,
		tenantID, keepID, pq.Array(mergeIDs)); err != nil {
		return fmt.Errorf("copy state history: %w", err)
	}
	return nil
}

func readFoldRows(rows *sql.Rows) (map[string]foldRow, error) {
	defer rows.Close()
	byID := map[string]foldRow{}
	for rows.Next() {
		r, err := scanFoldRow(rows)
		if err != nil {
			return nil, fmt.Errorf("read assets to fold: %w", err)
		}
		byID[r.id] = r
	}
	return byID, rows.Err()
}

// foldInto folds m into k and returns the values of m that k could not hold
// together with its own (m's side of every clash).
func foldInto(k *foldRow, m foldRow) map[string]any {
	conflicts := map[string]any{}
	k.tags = unionStrings(k.tags, m.tags)
	k.compliance = unionStrings(k.compliance, m.compliance)
	if len(k.compliance) > 20 { // check_compliance_scope_size; the rest stays in the alias snapshot
		conflicts["compliance_scope_overflow"] = k.compliance[20:]
		k.compliance = k.compliance[:20]
	}
	propConflicts := map[string]any{}
	k.props = mergeProps(k.props, m.props, "", propConflicts)
	if len(propConflicts) > 0 {
		conflicts["properties"] = propConflicts
	}
	fill := func(name string, dst *sql.NullString, src sql.NullString) {
		switch {
		case !src.Valid || src.String == "":
		case !dst.Valid || dst.String == "":
			*dst = src
		case dst.String != src.String:
			conflicts[name] = src.String
		}
	}
	fill("description", &k.description, m.description)
	fill("classification", &k.classification, m.classification)
	fill("environment", &k.environment, m.environment)
	fill("sub_type", &k.subType, m.subType)
	fill("business_impact_notes", &k.notes, m.notes)
	fill("regulatory_owner_id", &k.regOwner, m.regOwner)
	// The per-source attributes: the stronger value stands in until the
	// tenant's policy decides over the moved source records.
	fill("owner_ref", &k.ownerRef, m.ownerRef)
	k.dataClass = strongerNull(k.dataClass, m.dataClass, classRank)
	k.impactC = strongerNull(k.impactC, m.impactC, impactRank)
	k.impactI = strongerNull(k.impactI, m.impactI, impactRank)
	k.impactA = strongerNull(k.impactA, m.impactA, impactRank)
	if m.criticality != k.criticality {
		conflicts["criticality"] = m.criticality
	}
	if criticalityRank[m.criticality] > criticalityRank[k.criticality] {
		k.criticality = m.criticality
	}
	if m.exposure != k.exposure {
		conflicts["exposure"] = m.exposure
	}
	if exposureRank[m.exposure] > exposureRank[k.exposure] {
		k.exposure = m.exposure
	}
	if m.score.Valid && (!k.score.Valid || m.score.Float64 > k.score.Float64) {
		k.score = m.score
	}
	k.pii, k.phi, k.internet = k.pii || m.pii, k.phi || m.phi, k.internet || m.internet
	k.crown, k.override = k.crown || m.crown, k.override || m.override
	if m.firstSeen.Before(k.firstSeen) {
		k.firstSeen = m.firstSeen
	}
	if m.lastSeen.After(k.lastSeen) {
		k.lastSeen = m.lastSeen
	}
	if m.discovered.Valid && (!k.discovered.Valid || m.discovered.Time.Before(k.discovered.Time)) {
		k.discovered = m.discovered
	}
	if m.paused.Valid && (!k.paused.Valid || m.paused.Time.After(k.paused.Time)) {
		k.paused = m.paused
	}
	return conflicts
}

const foldRestricted = "restricted"

var (
	criticalityRank = map[string]int{pkgSevLow: 1, pkgSevMedium: 2, pkgSevHigh: 3, pkgSevCritical: 4}
	exposureRank    = map[string]int{"unknown": 0, "isolated": 1, "private": 2, foldRestricted: 3, "public": 4}
	impactRank      = map[string]int{pkgSevLow: 1, "moderate": 2, pkgSevHigh: 3}
	classRank       = map[string]int{"public": 1, "internal": 2, "confidential": 3, foldRestricted: 4, "secret": 5}
)

func strongerNull(a, b sql.NullString, rank map[string]int) sql.NullString {
	if !b.Valid || b.String == "" {
		return a
	}
	if !a.Valid || a.String == "" || rank[b.String] > rank[a.String] {
		return b
	}
	return a
}

func unionStrings(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, s := range append(append([]string{}, a...), b...) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// mergeProps deep-merges src into dst: objects recurse, lists are united, and
// a scalar both sides hold differently keeps dst's value while src's is
// recorded in conflicts under its dotted path.
func mergeProps(dst, src map[string]any, path string, conflicts map[string]any) map[string]any {
	if dst == nil {
		dst = map[string]any{}
	}
	keys := make([]string, 0, len(src))
	for k := range src {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		sv := src[k]
		p := k
		if path != "" {
			p = path + "." + k
		}
		dv, exists := dst[k]
		if !exists || dv == nil {
			dst[k] = sv
			continue
		}
		switch d := dv.(type) {
		case map[string]any:
			if s, ok := sv.(map[string]any); ok {
				dst[k] = mergeProps(d, s, p, conflicts)
				continue
			}
		case []any:
			if s, ok := sv.([]any); ok {
				dst[k] = unionAny(d, s)
				continue
			}
		}
		if !reflect.DeepEqual(dv, sv) {
			conflicts[p] = sv
		}
	}
	return dst
}

func unionAny(a, b []any) []any {
	seen := map[string]bool{}
	out := make([]any, 0, len(a)+len(b))
	for _, v := range append(append([]any{}, a...), b...) {
		j, _ := json.Marshal(v)
		if !seen[string(j)] {
			seen[string(j)] = true
			out = append(out, v)
		}
	}
	return out
}

// resolveMergedAttributes decides criticality, owner, exposure and data
// classification of the kept asset again from the per-source records, which
// moved with the merged assets, under the tenant's policy: a person's edit
// (a manual record) wins, otherwise the most trusted fresh source. An
// attribute without a source record keeps the stronger value the fold chose.
func resolveMergedAttributes(ctx context.Context, tx *sql.Tx, tenantID, keepID string) error {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return err
	}
	kid, err := shared.IDFromString(keepID)
	if err != nil {
		return err
	}
	policy := asset.DefaultReconciliationPolicy()
	var raw []byte
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(settings -> 'asset_reconciliation', '{}'::jsonb)
		FROM tenants WHERE id = $1`, tenantID).Scan(&raw); err != nil && err != sql.ErrNoRows {
		return fmt.Errorf("read reconciliation policy: %w", err)
	}
	var st tenant.AssetReconciliationSettings
	if json.Unmarshal(raw, &st) == nil {
		if p, perr := st.Policy(); perr == nil && (len(st.Default) > 0 || len(st.Classes) > 0) {
			policy = p
		}
	}
	obs, err := loadAttributeObservations(ctx, tx, tid, []string{keepID})
	if err != nil {
		return err
	}
	var crit, expo, owner, class string
	var ownerNull, classNull sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT criticality, exposure, owner_ref, data_classification
		FROM assets WHERE tenant_id = $1 AND id = $2`, tenantID, keepID).Scan(&crit, &expo, &ownerNull, &classNull); err != nil {
		return fmt.Errorf("read kept asset: %w", err)
	}
	owner, class = ownerNull.String, classNull.String
	current := map[asset.TrackedAttribute]string{
		asset.AttrCriticality: crit, asset.AttrExposure: expo,
		asset.AttrOwnerRef: owner, asset.AttrDataClassification: class,
	}
	now := time.Now()
	for _, attr := range asset.AllTrackedAttributes() {
		res := asset.ResolveFrom(attr, obs[kid], policy, now, current[attr])
		if err := markAttributeWinner(ctx, tx, tid, kid, attr, res.Winner); err != nil {
			return err
		}
		if res.Winner != nil && res.Winner.Value != current[attr] {
			if err := writeAssetAttribute(ctx, tx, tid, kid, attr, res.Winner.Value); err != nil {
				return err
			}
		}
	}
	return nil
}

// resolveAlias returns the asset an id was merged into, within the tenant.
func resolveAlias(ctx context.Context, q interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}, tenantID, aliasID string) (string, bool) {
	var id string
	err := q.QueryRowContext(ctx, `SELECT a.asset_id FROM asset_aliases a
		JOIN assets t ON t.tenant_id = a.tenant_id AND t.id = a.asset_id AND t.deleted_at IS NULL
		WHERE a.tenant_id = $1 AND a.alias_id = $2`, tenantID, aliasID).Scan(&id)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(id), true
}
