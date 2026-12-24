package postgres

// Asset technologies (docs/rfcs/RFC-112-asset-technologies.md): what a
// fingerprinting probe detected on an asset, with its category.

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assettech"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// AssetTechnologyRepository stores asset_technologies rows.
type AssetTechnologyRepository struct {
	db *DB
}

// NewAssetTechnologyRepository creates the repository.
func NewAssetTechnologyRepository(db *DB) *AssetTechnologyRepository {
	return &AssetTechnologyRepository{db: db}
}

var _ assettech.Repository = (*AssetTechnologyRepository)(nil)

// Enrich adds what a report knew about technologies the assets already
// show: the tool's category (never replacing a known one with other), its
// confidence, the source, the vendor and CPE it reported and the last
// sighting. It updates existing rows
// only, matched on the tenant, so it can neither add a technology nor
// touch another tenant's rows.
func (r *AssetTechnologyRepository) Enrich(ctx context.Context, tenantID shared.ID, techs []assettech.Technology) error {
	techs = dedupTechnologies(techs)
	if len(techs) == 0 {
		return nil
	}
	n := len(techs)
	ids, keys, cats, sources := make([]string, 0, n), make([]string, 0, n), make([]string, 0, n), make([]string, 0, n)
	vendors, cpes := make([]string, 0, n), make([]string, 0, n)
	confs := make([]int64, 0, n)
	lasts := make([]time.Time, 0, n)
	secondary := make([]bool, 0, n)
	for _, t := range techs {
		secondary = append(secondary, t.Secondary)
		ids = append(ids, t.AssetID.String())
		keys = append(keys, t.Key)
		cats = append(cats, string(t.Category))
		confs = append(confs, int64(t.Confidence))
		sources = append(sources, t.Source)
		vendors = append(vendors, t.Vendor)
		cpes = append(cpes, t.CPE)
		lasts = append(lasts, t.LastSeen.UTC())
	}
	_, err := r.db.ExecContext(ctx, `
		UPDATE asset_technologies t SET
		       category   = CASE WHEN v.category <> 'other' AND (NOT v.secondary OR t.category = 'other') THEN v.category ELSE t.category END,
		       confidence = CASE WHEN v.confidence > 0 AND (NOT v.secondary OR v.source = t.source OR t.source = '') THEN v.confidence ELSE t.confidence END,
		       source     = CASE WHEN v.source <> '' AND (NOT v.secondary OR t.source = '') THEN v.source ELSE t.source END,
		       vendor     = CASE WHEN v.secondary AND COALESCE(t.vendor, '') <> '' THEN t.vendor ELSE COALESCE(NULLIF(v.vendor, ''), t.vendor) END,
		       cpe        = CASE WHEN v.secondary AND COALESCE(t.cpe, '') <> '' THEN t.cpe ELSE COALESCE(NULLIF(v.cpe, ''), t.cpe) END,
		       last_seen  = GREATEST(t.last_seen, v.last_seen),
		       updated_at = now()
		  FROM unnest($2::uuid[], $3::text[], $4::text[], $5::int[], $6::text[], $7::timestamptz[], $8::text[], $9::text[], $10::bool[])
		       AS v(asset_id, name_key, category, confidence, source, last_seen, vendor, cpe, secondary)
		 WHERE t.tenant_id = $1 AND t.asset_id = v.asset_id AND t.name_key = v.name_key`,
		tenantID.String(), pq.Array(ids), pq.Array(keys), pq.Array(cats), pq.Array(confs), pq.Array(sources), pq.Array(lasts),
		pq.Array(vendors), pq.Array(cpes), pq.Array(secondary))
	if err != nil {
		return fmt.Errorf("enrich asset technologies: %w", err)
	}
	return nil
}

// ListByAsset returns the asset's technologies, tenant-scoped.
func (r *AssetTechnologyRepository) ListByAsset(ctx context.Context, tenantID, assetID shared.ID) ([]assettech.Technology, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT t.name_key, t.name, t.version, t.category, t.confidence, t.source, COALESCE(t.vendor, ''), COALESCE(t.cpe, ''),
		       t.first_seen, t.last_seen, COALESCE(t.product_id::text, ''), t.in_set,
		       t.in_set OR (t.product_id IS NOT NULL AND `+currentSoftwareLinkSQL+`)
		  FROM asset_technologies t
		 WHERE t.tenant_id = $1 AND t.asset_id = $2
		 ORDER BY t.category, t.name_key
		 LIMIT $3`, tenantID.String(), assetID.String(), assettech.MaxListed)
	if err != nil {
		return nil, fmt.Errorf("list asset technologies: %w", err)
	}
	defer rows.Close()
	var out []assettech.Technology
	for rows.Next() {
		t := assettech.Technology{AssetID: assetID}
		var cat, product string
		if err := rows.Scan(&t.Key, &t.Name, &t.Version, &cat, &t.Confidence, &t.Source, &t.Vendor, &t.CPE, &t.FirstSeen, &t.LastSeen,
			&product, &t.InSet, &t.Reported); err != nil {
			return nil, fmt.Errorf("scan asset technology: %w", err)
		}
		t.Category = assettech.Category(cat)
		if id, err := shared.IDFromString(product); err == nil {
			t.ProductID = id
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ListByAssets returns, for each of the tenant's assets, at most perAsset
// of its technologies ordered by category and name.
func (r *AssetTechnologyRepository) ListByAssets(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID, perAsset int) (map[shared.ID][]assettech.Technology, error) {
	out := map[shared.ID][]assettech.Technology{}
	if len(assetIDs) == 0 || perAsset <= 0 {
		return out, nil
	}
	ids := make([]string, 0, len(assetIDs))
	for _, id := range assetIDs {
		ids = append(ids, id.String())
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT asset_id, name_key, name, version, category, confidence, source, first_seen, last_seen
		  FROM (SELECT t.*, row_number() OVER (PARTITION BY asset_id ORDER BY category, name_key) AS rn
		          FROM asset_technologies t
		         WHERE t.tenant_id = $1 AND t.asset_id = ANY($2::uuid[])) x
		 WHERE rn <= $3
		 ORDER BY asset_id, category, name_key`, tenantID.String(), pq.Array(ids), perAsset)
	if err != nil {
		return nil, fmt.Errorf("list technologies of assets: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, cat string
		var t assettech.Technology
		if err := rows.Scan(&id, &t.Key, &t.Name, &t.Version, &cat, &t.Confidence, &t.Source, &t.FirstSeen, &t.LastSeen); err != nil {
			return nil, fmt.Errorf("scan technology of assets: %w", err)
		}
		aid, err := shared.IDFromString(id)
		if err != nil {
			continue
		}
		t.AssetID, t.Category = aid, assettech.Category(cat)
		out[aid] = append(out[aid], t)
	}
	return out, rows.Err()
}

// shownTechnologiesSQL is an asset's technologies in stored element form
// ("Name" or "Name:version"), as a JSON array, for the set lock query.
const shownTechnologiesSQL = `COALESCE((SELECT jsonb_agg(CASE WHEN t.version = '' THEN t.name ELSE t.name || ':' || t.version END
		ORDER BY t.name_key) FROM asset_technologies t WHERE t.tenant_id = assets.tenant_id AND t.asset_id = assets.id AND t.in_set), 'null'::jsonb)`

// writeAssetTechnologiesTx makes the asset's technologies the resolved,
// collapsed set, in the transaction that resolved it: rows for technologies
// no longer shown are deleted, new ones are inserted (categorized by name;
// ingest adds the tool's category afterwards) and a changed version is
// updated. A technology the set no longer shows that a current software
// link names stays, marked as not in the set (in_set false): its findings
// are still open, and not being seen is not being gone. A set element
// without a version never blanks the version such a link gives. The
// retired properties.technologies key is removed.
func writeAssetTechnologiesTx(ctx context.Context, tx *sql.Tx, tenantID, assetID shared.ID, elements []string, now time.Time) error {
	keys, names, versions, cats := make([]string, 0, len(elements)), make([]string, 0, len(elements)),
		make([]string, 0, len(elements)), make([]string, 0, len(elements))
	for _, e := range elements {
		name, version := assettech.Split(e)
		k := assettech.Key(name)
		if k == "" {
			continue
		}
		if len(keys) >= assettech.MaxPerAsset {
			break // the cap holds on what is stored, not only per report
		}
		keys = append(keys, k)
		names = append(names, name)
		versions = append(versions, version)
		cats = append(cats, string(assettech.Classify(k, nil)))
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE asset_technologies t SET in_set = false, updated_at = now()
		 WHERE t.tenant_id = $1 AND t.asset_id = $2 AND t.in_set AND NOT (t.name_key = ANY($3::text[]))
		   AND t.product_id IS NOT NULL AND `+currentSoftwareLinkSQL,
		tenantID.String(), assetID.String(), pq.Array(keys)); err != nil {
		return fmt.Errorf("keep software technologies: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM asset_technologies
		 WHERE tenant_id = $1 AND asset_id = $2 AND in_set AND NOT (name_key = ANY($3::text[]))`,
		tenantID.String(), assetID.String(), pq.Array(keys)); err != nil {
		return fmt.Errorf("prune asset technologies: %w", err)
	}
	if len(keys) > 0 {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO asset_technologies (tenant_id, asset_id, name_key, name, version, category, first_seen, last_seen)
			SELECT a.tenant_id, a.id, v.name_key, v.name, v.version, v.category, $6, $6
			  FROM unnest($3::text[], $4::text[], $5::text[], $7::text[]) AS v(name_key, name, version, category)
			  JOIN assets a ON a.tenant_id = $1 AND a.id = $2
			ON CONFLICT ON CONSTRAINT pk_asset_technologies DO UPDATE SET
			       name = EXCLUDED.name,
			       version = CASE WHEN EXCLUDED.version = '' AND asset_technologies.product_id IS NOT NULL
			                      THEN asset_technologies.version ELSE EXCLUDED.version END,
			       in_set = true, updated_at = now()
			 WHERE NOT asset_technologies.in_set OR asset_technologies.name IS DISTINCT FROM EXCLUDED.name
			    OR (asset_technologies.version IS DISTINCT FROM EXCLUDED.version
			        AND NOT (EXCLUDED.version = '' AND asset_technologies.product_id IS NOT NULL))`,
			tenantID.String(), assetID.String(), pq.Array(keys), pq.Array(names), pq.Array(versions), now.UTC(), pq.Array(cats)); err != nil {
			return fmt.Errorf("write asset technologies: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE assets SET properties = properties - 'technologies'
		 WHERE tenant_id = $1 AND id = $2 AND properties ? 'technologies'`,
		tenantID.String(), assetID.String()); err != nil {
		return fmt.Errorf("drop retired technologies property: %w", err)
	}
	return nil
}

// dedupTechnologies keeps one technology per (asset, key), so one
// statement never meets the same key twice: the latest sighting wins, a
// known category, a reported CPE and the highest confidence are kept.
func dedupTechnologies(in []assettech.Technology) []assettech.Technology {
	type k struct {
		asset shared.ID
		key   string
	}
	idx := make(map[k]int, len(in))
	out := make([]assettech.Technology, 0, len(in))
	for _, t := range in {
		if t.AssetID.IsZero() || t.Key == "" || !t.Category.IsValid() {
			continue
		}
		key := k{t.AssetID, t.Key}
		i, ok := idx[key]
		if !ok {
			idx[key] = len(out)
			out = append(out, t)
			continue
		}
		prev := out[i]
		if t.Category == assettech.CategoryOther {
			t.Category = prev.Category
		}
		if t.Confidence < prev.Confidence {
			t.Confidence = prev.Confidence
		}
		if t.CPE == "" {
			t.Vendor, t.CPE = prev.Vendor, prev.CPE
		}
		if prev.LastSeen.After(t.LastSeen) {
			t.LastSeen = prev.LastSeen
		}
		out[i] = t
	}
	return out
}

// Facets returns the technologies on the tenant's assets the access scope
// admits (the same predicate as the asset list, so a scoped user never sees
// a name only an asset outside their scope carries), most used first. q
// filters names by substring (case-insensitive), category by category.
func (r *AssetTechnologyRepository) Facets(ctx context.Context, tenantID shared.ID, access asset.AccessScope,
	q string, category assettech.Category, limit int,
) ([]assettech.Facet, error) {
	if limit <= 0 || limit > assettech.MaxFacets {
		limit = assettech.MaxFacets
	}
	where := "t.tenant_id = $1 AND a.deleted_at IS NULL AND NOT out_of_scope_hides(a.out_of_scope_kind)"
	args := []any{tenantID.String()}
	idx := 2
	if k := assettech.Key(q); k != "" {
		where += fmt.Sprintf(` AND t.name_key LIKE $%d ESCAPE '\'`, idx)
		args = append(args, wrapLikePattern(k))
		idx++
	}
	if category.IsValid() {
		where += fmt.Sprintf(" AND t.category = $%d", idx)
		args = append(args, string(category))
		idx++
	}
	if cond, scopeArgs := dataScopeCondition(access, tenantID.String(), idx); cond != "" {
		where += " AND " + cond
		args = append(args, scopeArgs...)
		idx += len(scopeArgs)
	}
	args = append(args, limit)
	rows, err := r.db.QueryContext(ctx, fmt.Sprintf(`
		SELECT t.name_key, min(t.name), mode() WITHIN GROUP (ORDER BY t.category), count(DISTINCT t.asset_id)
		  FROM asset_technologies t
		  JOIN assets a ON a.tenant_id = t.tenant_id AND a.id = t.asset_id
		 WHERE %s
		 GROUP BY t.name_key
		 ORDER BY count(DISTINCT t.asset_id) DESC, t.name_key
		 LIMIT $%d`, where, idx), args...)
	if err != nil {
		return nil, fmt.Errorf("technology facets: %w", err)
	}
	defer rows.Close()
	out := []assettech.Facet{}
	for rows.Next() {
		var f assettech.Facet
		var cat string
		if err := rows.Scan(&f.Key, &f.Name, &cat, &f.AssetCount); err != nil {
			return nil, fmt.Errorf("scan technology facet: %w", err)
		}
		f.Category = assettech.Category(cat)
		out = append(out, f)
	}
	return out, rows.Err()
}
