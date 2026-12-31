package postgres

// Undoing a soft delete. The delete moves every row that linked the asset to
// something into asset_deleted_links; the restore moves them back, except
// those whose other end is gone. Design: docs/architecture/asset-deletion.md.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/limits"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const (
	deletedAssetKind = "asset" // {"name": the original name}
	deletedChildKind = "child" // {"id": an asset whose parent this was}
)

var _ asset.Restorer = (*AssetRepository)(nil)

// assetLinkTable is a table whose rows link an asset to something. Its rows
// leave with a deleted asset and come back with a restored one.
type assetLinkTable struct {
	name string
	// where selects the asset's rows in the delete ($1 the asset id).
	where string
	// still decides, for a kept row (x), whether it may come back: what it
	// points at still exists in this tenant ($1 tenant, $2 asset, k the kept
	// row's envelope).
	still string
	// clear names columns that are emptied when the row they point at is
	// gone, with the table they point at: they say who did it, not what is
	// linked. Every foreign key is in still or here
	// (TestAssetRestore_EveryForeignKeyIsChecked): one that is not would fail
	// the whole restore.
	clear map[string]string
}

// activeMemberSince admits a person who is an active member now and has been
// one since the delete: somebody who left and was invited again does not get
// old access back.
const activeMemberSince = `EXISTS (SELECT 1 FROM tenant_members tm
	WHERE tm.tenant_id = $1::uuid AND tm.user_id = x.user_id AND tm.status = 'active' AND tm.joined_at <= k.created_at)`

const (
	linkOfAsset = `asset_id = $1`
	usersTable  = "users"
)

// assetLinkTables, in the order they come back.
var assetLinkTables = []assetLinkTable{
	{name: "asset_group_members", where: linkOfAsset,
		still: `EXISTS (SELECT 1 FROM asset_groups g WHERE g.id = x.asset_group_id AND g.tenant_id = $1::uuid)`},
	{name: "asset_owners", where: linkOfAsset,
		still: `(x.user_id IS NULL OR ` + activeMemberSince + `)
			AND (x.group_id IS NULL OR EXISTS (SELECT 1 FROM groups g WHERE g.id = x.group_id AND g.tenant_id = $1::uuid))
			AND (x.assignment_source IS DISTINCT FROM 'scope_rule'
			     OR EXISTS (SELECT 1 FROM group_asset_scope_rules sr WHERE sr.id = x.scope_rule_id AND sr.tenant_id = $1::uuid AND sr.is_active))`,
		clear: map[string]string{"assigned_by": usersTable, "scope_rule_id": "group_asset_scope_rules"}},
	{name: "asset_access_grants", where: linkOfAsset, still: activeMemberSince,
		clear: map[string]string{"granted_by": usersTable}},
	{name: "asset_relationships", where: `source_asset_id = $1 OR target_asset_id = $1`, still: otherEndLive},
	{name: "relationship_suggestions", where: `source_asset_id = $1 OR target_asset_id = $1`, still: otherEndLive,
		clear: map[string]string{"reviewed_by": usersTable}},
	{name: "business_unit_assets", where: linkOfAsset,
		still: `EXISTS (SELECT 1 FROM business_units u WHERE u.id = x.business_unit_id AND u.tenant_id = $1::uuid)`},
	{name: "business_service_assets", where: linkOfAsset,
		still: `EXISTS (SELECT 1 FROM business_services s WHERE s.id = x.service_id AND s.tenant_id = $1::uuid)`},
	{name: "compensating_control_assets", where: linkOfAsset,
		still: `EXISTS (SELECT 1 FROM compensating_controls c WHERE c.id = x.control_id AND c.tenant_id = $1::uuid)`},
	{name: "asset_identifiers", where: linkOfAsset, still: sqlTrue},
	{name: "asset_services", where: linkOfAsset, still: sqlTrue},
	{name: "asset_package_lists", where: linkOfAsset, still: sqlTrue},
	{name: "asset_software", where: `asset_id = $1 AND source = 'package'`,
		still: `EXISTS (SELECT 1 FROM software_versions v WHERE v.id = x.software_version_id)
			AND EXISTS (SELECT 1 FROM software_products p WHERE p.id = x.product_id)`},
	{name: "asset_software_edges", where: linkOfAsset,
		still: `(SELECT count(*) FROM asset_software s WHERE s.id IN (x.parent_id, x.child_id)
			AND s.tenant_id = $1::uuid AND s.asset_id = $2::uuid) = 2`},
}

// otherEndLive: both ends exist and are not deleted (the restored one is live
// again by then).
const otherEndLive = `(SELECT count(*) FROM assets e WHERE e.tenant_id = $1::uuid
	AND e.id IN (x.source_asset_id, x.target_asset_id) AND e.deleted_at IS NULL) = 2`

// assetForgetStatements remove what a deleted asset does not get back: its
// data scope rows (made again from the owners and grants), scan coverage (a
// restored asset is due again) and pending duplicate reviews (found again).
// $1 is the asset id.
var assetForgetStatements = []string{
	`DELETE FROM user_accessible_assets WHERE asset_id = $1`,
	`DELETE FROM asset_coverage WHERE tenant_id = (SELECT tenant_id FROM assets WHERE id = $1) AND asset_id = $1`,
	`DELETE FROM asset_dedup_review WHERE status = 'pending' AND (keep_asset_id = $1 OR $1 = ANY(merge_asset_ids))`,
}

// detachDeletedAsset moves the rows that make an asset appear in lists or
// receive work into asset_deleted_links. The asset is already checked against
// the tenant and locked.
func detachDeletedAsset(ctx context.Context, tx *sql.Tx, tenantID, assetID shared.ID) error {
	// Last to come back, first to leave: the edges go before the packages
	// they hang on.
	for i := len(assetLinkTables) - 1; i >= 0; i-- {
		t := assetLinkTables[i]
		//nolint:gosec // G202: table names and conditions are the constants above
		if _, err := tx.ExecContext(ctx, `
			WITH gone AS (DELETE FROM `+t.name+` WHERE `+t.where+` RETURNING *)
			INSERT INTO asset_deleted_links (tenant_id, asset_id, kind, row_data)
			SELECT $2::uuid, $1::uuid, '`+t.name+`', to_jsonb(gone) FROM gone`,
			assetID.String(), tenantID.String()); err != nil {
			return fmt.Errorf("failed to detach deleted asset (%s): %w", t.name, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `
		WITH child AS (UPDATE assets SET parent_id = NULL WHERE tenant_id = $2::uuid AND parent_id = $1::uuid RETURNING id)
		INSERT INTO asset_deleted_links (tenant_id, asset_id, kind, row_data)
		SELECT $2::uuid, $1::uuid, '`+deletedChildKind+`', jsonb_build_object('id', id) FROM child`,
		assetID.String(), tenantID.String()); err != nil {
		return fmt.Errorf("failed to detach the children of a deleted asset: %w", err)
	}
	for _, stmt := range assetForgetStatements {
		if _, err := tx.ExecContext(ctx, stmt, assetID.String()); err != nil {
			return fmt.Errorf("failed to detach deleted asset: %w", err)
		}
	}
	return nil
}

const deletedAssetSQL = `
	SELECT l.row_data->>'name', a.deleted_at, a.deleted_by::text
	  FROM assets a
	  JOIN asset_deleted_links l ON l.tenant_id = a.tenant_id AND l.asset_id = a.id AND l.kind = '` + deletedAssetKind + `'
	 WHERE a.tenant_id = $1 AND a.id = $2 AND a.deleted_at IS NOT NULL`

// forgetPersonInDeletedLinks removes an erased person from what deleted assets
// are kept with, in every organization: what the person owned or could open
// goes, and "who did it" is emptied in the other rows. $1 is the user id.
// Kept rows live 30 days at most, so the whole table is read.
func forgetPersonInDeletedLinks(ctx context.Context, tx *sql.Tx, userID shared.ID) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM asset_deleted_links WHERE row_data->>'user_id' = $1`, userID.String()); err != nil {
		return fmt.Errorf("remove kept asset access: %w", err)
	}
	for _, t := range assetLinkTables {
		for col, ref := range t.clear {
			if ref != usersTable {
				continue
			}
			//nolint:gosec // G202: table and column names are the constants above
			if _, err := tx.ExecContext(ctx, `
				UPDATE asset_deleted_links SET row_data = jsonb_set(row_data, '{`+col+`}', 'null')
				 WHERE kind = '`+t.name+`' AND row_data->>'`+col+`' = $1`, userID.String()); err != nil {
				return fmt.Errorf("clear %s in kept asset links: %w", col, err)
			}
		}
	}
	return nil
}

func scanDeletedAsset(row *sql.Row, id shared.ID) (asset.DeletedAsset, error) {
	var d asset.DeletedAsset
	var by sql.NullString
	if err := row.Scan(&d.Name, &d.DeletedAt, &by); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return d, asset.NotFoundError(id)
		}
		return d, fmt.Errorf("failed to read deleted asset: %w", err)
	}
	if by.Valid {
		u, err := shared.IDFromString(by.String)
		if err != nil {
			return d, fmt.Errorf("failed to read deleted asset: %w", err)
		}
		d.DeletedBy = &u
	}
	return d, nil
}

// DeletedAsset implements asset.Restorer.
func (r *AssetRepository) DeletedAsset(ctx context.Context, tenantID, id shared.ID) (asset.DeletedAsset, error) {
	return scanDeletedAsset(r.db.QueryRowContext(ctx, deletedAssetSQL, tenantID.String(), id.String()), id)
}

// Restore implements asset.Restorer.
func (r *AssetRepository) Restore(ctx context.Context, tenantID, id shared.ID) (asset.RestoredAsset, error) {
	var out asset.RestoredAsset
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return out, fmt.Errorf("failed to begin asset restore: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	del, err := scanDeletedAsset(tx.QueryRowContext(ctx, deletedAssetSQL+` FOR UPDATE OF a`, tenantID.String(), id.String()), id)
	if err != nil {
		return out, err
	}
	if err := r.checkLimit(ctx, tenantID, limits.Assets, 1); err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE assets SET deleted_at = NULL, deleted_by = NULL, name = $3, updated_at = NOW()
		 WHERE tenant_id = $1 AND id = $2`, tenantID.String(), id.String(), del.Name); err != nil {
		if isUniqueViolation(err) {
			return out, asset.ErrRestoreNameInUse
		}
		return out, fmt.Errorf("failed to restore asset: %w", err)
	}
	if err := handOverLinks(ctx, tx, tenantID, id); err != nil {
		return out, err
	}
	for _, t := range assetLinkTables {
		left, err := putBackLinks(ctx, tx, t, tenantID, id)
		if err != nil {
			return out, err
		}
		out.LeftOut += left
	}
	if err := withdrawRestoredLists(ctx, tx, tenantID, id); err != nil {
		return out, err
	}
	left, err := putBackChildren(ctx, tx, tenantID, id)
	if err != nil {
		return out, err
	}
	out.LeftOut += left
	// Owners and groups give access through the triggers of asset_owners;
	// personal grants have none.
	if _, err := tx.ExecContext(ctx,
		`SELECT refresh_access_for_grant_add(asset_id, user_id) FROM asset_access_grants WHERE tenant_id = $1 AND asset_id = $2`,
		tenantID.String(), id.String()); err != nil {
		return out, fmt.Errorf("failed to refresh access of a restored asset: %w", err)
	}
	if out.GroupIDs, err = restoredGroups(ctx, tx, tenantID, id); err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM asset_deleted_links WHERE tenant_id = $1 AND asset_id = $2`,
		tenantID.String(), id.String()); err != nil {
		return out, fmt.Errorf("failed to clear kept links: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return out, fmt.Errorf("failed to commit asset restore: %w", err)
	}
	out.Name = del.Name
	return out, nil
}

// handOverLinks gives a link whose other end is deleted too, and can be
// restored, to that other end: it comes back when both are back.
func handOverLinks(ctx context.Context, tx *sql.Tx, tenantID, id shared.ID) error {
	if _, err := tx.ExecContext(ctx, `
		UPDATE asset_deleted_links k SET asset_id = o.id
		  FROM assets o
		 WHERE k.tenant_id = $1::uuid AND k.asset_id = $2::uuid
		   AND k.kind IN ('asset_relationships', 'relationship_suggestions')
		   AND o.tenant_id = k.tenant_id AND o.deleted_at IS NOT NULL
		   AND o.id = CASE WHEN (k.row_data->>'source_asset_id')::uuid = $2::uuid
		                   THEN (k.row_data->>'target_asset_id')::uuid
		                   ELSE (k.row_data->>'source_asset_id')::uuid END
		   AND EXISTS (SELECT 1 FROM asset_deleted_links n
		                WHERE n.tenant_id = o.tenant_id AND n.asset_id = o.id AND n.kind = '`+deletedAssetKind+`')`,
		tenantID.String(), id.String()); err != nil {
		return fmt.Errorf("failed to hand over links: %w", err)
	}
	return nil
}

// putBackLinks re-inserts the kept rows of one table and returns how many did
// not come back.
func putBackLinks(ctx context.Context, tx *sql.Tx, t assetLinkTable, tenantID, id shared.ID) (int, error) {
	// Only the columns the kept rows have: one added since takes its default,
	// one dropped since is ignored. The names come from the catalog, quoted.
	var kept int
	var columns, values sql.NullString
	clearSQL := `CASE a.attname`
	for col, ref := range t.clear {
		clearSQL += ` WHEN '` + col + `' THEN '(SELECT ref.id FROM ` + ref + ` ref WHERE ref.id = x.` + col + `)'`
	}
	clearSQL += ` ELSE 'x.' || quote_ident(a.attname) END`
	if len(t.clear) == 0 {
		clearSQL = `'x.' || quote_ident(a.attname)`
	}
	if err := tx.QueryRowContext(ctx, `
		WITH kept AS (
			SELECT row_data FROM asset_deleted_links
			 WHERE tenant_id = $1 AND asset_id = $2 AND kind = '`+t.name+`'),
		have AS (SELECT row_data FROM kept LIMIT 1)
		SELECT (SELECT count(*) FROM kept),
		       string_agg(quote_ident(a.attname), ', ' ORDER BY a.attnum),
		       string_agg(`+clearSQL+`, ', ' ORDER BY a.attnum)
		  FROM pg_attribute a, have
		 WHERE a.attrelid = '`+t.name+`'::regclass AND a.attnum > 0 AND NOT a.attisdropped
		   AND a.attgenerated = '' AND have.row_data ? a.attname`,
		tenantID.String(), id.String()).Scan(&kept, &columns, &values); err != nil {
		return 0, fmt.Errorf("failed to read kept links (%s): %w", t.name, err)
	}
	if kept == 0 || !columns.Valid {
		return kept, nil
	}
	//nolint:gosec // G202: constants above; the columns come quoted from the catalog
	res, err := tx.ExecContext(ctx, `
		INSERT INTO `+t.name+` (`+columns.String+`)
		SELECT `+values.String+`
		  FROM asset_deleted_links k
		 CROSS JOIN LATERAL jsonb_populate_record(NULL::`+t.name+`, k.row_data) x
		 WHERE k.tenant_id = $1::uuid AND k.asset_id = $2::uuid AND k.kind = '`+t.name+`' AND `+t.still+`
		ON CONFLICT DO NOTHING`, tenantID.String(), id.String())
	if err != nil {
		return 0, fmt.Errorf("failed to put back links (%s): %w", t.name, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return kept - int(n), nil
}

// putBackChildren makes the asset the parent again of the children that have
// no other parent now. An asset above the restored one cannot be its child.
func putBackChildren(ctx context.Context, tx *sql.Tx, tenantID, id shared.ID) (int, error) {
	var left int
	if err := tx.QueryRowContext(ctx, `
		WITH RECURSIVE above AS (
			SELECT id, parent_id FROM assets WHERE tenant_id = $1::uuid AND id = $2::uuid
			UNION
			SELECT p.id, p.parent_id FROM assets p JOIN above ON p.id = above.parent_id WHERE p.tenant_id = $1::uuid),
		kept AS (
			SELECT (row_data->>'id')::uuid AS id FROM asset_deleted_links
			 WHERE tenant_id = $1::uuid AND asset_id = $2::uuid AND kind = '`+deletedChildKind+`'),
		back AS (
			UPDATE assets c SET parent_id = $2::uuid FROM kept
			 WHERE c.tenant_id = $1::uuid AND c.id = kept.id AND c.parent_id IS NULL
			   AND c.id NOT IN (SELECT id FROM above)
			RETURNING c.id)
		SELECT (SELECT count(*) FROM kept) - (SELECT count(*) FROM back)`,
		tenantID.String(), id.String()).Scan(&left); err != nil {
		return 0, fmt.Errorf("failed to put back children: %w", err)
	}
	return left, nil
}

func restoredGroups(ctx context.Context, tx *sql.Tx, tenantID, id shared.ID) ([]shared.ID, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT m.asset_group_id::text FROM asset_group_members m
		  JOIN asset_groups g ON g.id = m.asset_group_id AND g.tenant_id = $1
		 WHERE m.asset_id = $2`, tenantID.String(), id.String())
	if err != nil {
		return nil, fmt.Errorf("failed to list restored groups: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []shared.ID
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		g, err := shared.IDFromString(s)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
