package postgres

// The package lists an asset received (asset_package_lists): which of two
// lists of a source is the newer, and what a list proves.
// Spec: server/docs/specs/package-list-times.md.

import (
	"context"
	"database/sql"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/software"
)

// listTimeArg is a list's time as a query argument: NULL when it has none.
func listTimeArg(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC()
}

// takePackageLists decides which files of the snapshot are taken: one whose
// list is older than a list already known from the same source is not. It
// returns the packages of the others. The lists stay locked until the
// transaction ends, so of two lists at the same time the second sees what the
// first decided. A snapshot without a channel has no order and is all taken.
func takePackageLists(ctx context.Context, tx *sql.Tx, tenantID shared.ID, snap software.PackageSnapshot,
	res *software.PackageWriteResult) ([]software.PackageNode, error) {
	if len(snap.Packages) == 0 {
		return snap.Packages, nil
	}
	if snap.Channel != "" {
		// One package import per asset at a time: sources share the package
		// rows, so locking the lists of one source alone would not order them.
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('openctem.asset_package_lists:' || $1::text), hashtext($2::text))`,
			tenantID.String(), snap.AssetID.String()); err != nil {
			return nil, fmt.Errorf("package lists lock: %w", err)
		}
	}
	// The asset before its rows, as a merge and a removal lock them. Without
	// this, the first new package would ask for the asset while its lists are
	// already held here: a deadlock.
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM assets WHERE tenant_id = $1 AND id = $2 FOR KEY SHARE`,
		tenantID.String(), snap.AssetID.String()); err != nil {
		return nil, fmt.Errorf("package lists asset lock: %w", err)
	}
	if snap.Channel == "" {
		return snap.Packages, nil
	}
	perFile := packagesPerFile(snap)
	known, err := lockPackageLists(ctx, tx, tenantID, snap, perFile)
	if err != nil {
		return nil, err
	}
	var older map[string]bool
	older, res.OlderPackageLists = olderPackageLists(snap.ObservedAt, perFile, known)
	nodes := snap.Packages
	if len(older) > 0 {
		nodes = slices.DeleteFunc(slices.Clone(nodes), func(n software.PackageNode) bool {
			return older[software.CleanLocation(n.Location)]
		})
	}
	files, counts := make([]string, 0, len(perFile)), make([]int64, 0, len(perFile))
	for file, n := range perFile {
		if !older[file] {
			files, counts = append(files, file), append(counts, int64(n))
		}
	}
	// GREATEST ignores NULL: a list without a time leaves the known ones. One
	// that only adds packages does not describe the file, so it is no newer
	// state of it either.
	at := listTimeArg(snap.ObservedAt)
	if !snap.Replace {
		at = nil
	}
	// Nor is a complete list a proof when another source has a newer one: that
	// one may have seen a package that is gone again.
	if _, err := tx.ExecContext(ctx, `
		UPDATE asset_package_lists l SET
			observed_at = GREATEST(l.observed_at, $6::timestamptz),
			complete_observed_at = CASE WHEN $7 AND NOT EXISTS (
					SELECT 1 FROM asset_package_lists o
					WHERE o.tenant_id = $1 AND o.asset_id = $2 AND o.location = l.location AND o.channel <> $3
					  AND o.observed_at > $6::timestamptz)
				THEN GREATEST(l.complete_observed_at, $6::timestamptz) ELSE l.complete_observed_at END,
			imported_at = GREATEST(l.imported_at, now(), $6::timestamptz), packages = k.n
		FROM unnest($4::text[], $5::int[]) AS k(file, n)
		WHERE l.tenant_id = $1 AND l.asset_id = $2 AND l.channel = $3 AND l.location = k.file`,
		tenantID.String(), snap.AssetID.String(), snap.Channel, pq.Array(files), pq.Array(counts),
		at, snap.Complete && !snap.Partial); err != nil {
		return nil, fmt.Errorf("package lists: %w", err)
	}
	return nodes, nil
}

// packagesPerFile counts the packages the snapshot names in each file.
func packagesPerFile(snap software.PackageSnapshot) map[string]int {
	perFile := map[string]int{}
	seen := make(map[[2]string]bool, len(snap.Packages))
	for _, n := range snap.Packages {
		k := [2]string{software.CleanLocation(n.Location), n.PURL.String()}
		if !seen[k] {
			seen[k] = true
			perFile[k[0]]++
		}
	}
	return perFile
}

// olderPackageLists is the rule: a file whose known list is newer than at is
// not taken. A list without a time is never older.
func olderPackageLists(at time.Time, perFile map[string]int, known map[string]time.Time) (map[string]bool, software.OlderPackageLists) {
	files := map[string]bool{}
	var sum software.OlderPackageLists
	for file, k := range known {
		if at.IsZero() || !at.Before(k) {
			continue
		}
		files[file] = true
		sum.OlderLists++
		sum.OlderPackages += perFile[file]
		if sum.KnownListAt == nil || k.After(*sum.KnownListAt) {
			sum.KnownListAt = &k
		}
	}
	return files, sum
}

// PreviewPackageLists says which files of the snapshot WritePackages would
// leave out as older, and changes nothing.
func (r *ComponentRepository) PreviewPackageLists(ctx context.Context, tenantID shared.ID, snap software.PackageSnapshot) (software.OlderPackageLists, error) {
	if snap.Channel == "" || snap.ObservedAt.IsZero() || len(snap.Packages) == 0 {
		return software.OlderPackageLists{}, nil
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT location, observed_at FROM asset_package_lists
		WHERE tenant_id = $1 AND asset_id = $2 AND channel = $3 AND observed_at > $4`,
		tenantID.String(), snap.AssetID.String(), snap.Channel, snap.ObservedAt.UTC())
	if err != nil {
		return software.OlderPackageLists{}, fmt.Errorf("preview package lists: %w", err)
	}
	known, err := scanPackageLists(rows)
	if err != nil {
		return software.OlderPackageLists{}, fmt.Errorf("preview package lists: %w", err)
	}
	perFile := packagesPerFile(snap)
	maps.DeleteFunc(known, func(file string, _ time.Time) bool { return perFile[file] == 0 })
	_, sum := olderPackageLists(snap.ObservedAt, perFile, known)
	return sum, nil
}

// scanPackageLists reads the known time per file, without those that have none.
func scanPackageLists(rows *sql.Rows) (map[string]time.Time, error) {
	defer func() { _ = rows.Close() }()
	known := map[string]time.Time{}
	for rows.Next() {
		var file string
		var at sql.NullTime
		if err := rows.Scan(&file, &at); err != nil {
			return nil, err
		}
		if at.Valid {
			known[file] = at.Time.UTC()
		}
	}
	return known, rows.Err()
}

// lockPackageLists makes sure the source has a row for each file, locks them
// in file order and returns the newest time known for each that has one.
func lockPackageLists(ctx context.Context, tx *sql.Tx, tenantID shared.ID, snap software.PackageSnapshot,
	perFile map[string]int) (map[string]time.Time, error) {
	files := make([]string, 0, len(perFile))
	for file := range perFile {
		files = append(files, file)
	}
	slices.Sort(files)
	args := []any{tenantID.String(), snap.AssetID.String(), snap.Channel, pq.Array(files)}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO asset_package_lists (tenant_id, asset_id, channel, location)
		SELECT $1, $2, $3, k.f FROM unnest($4::text[]) WITH ORDINALITY AS k(f, ord) ORDER BY k.ord
		ON CONFLICT DO NOTHING`, args...); err != nil {
		return nil, fmt.Errorf("package lists: %w", err)
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT location, observed_at FROM asset_package_lists
		WHERE tenant_id = $1 AND asset_id = $2 AND channel = $3 AND location = ANY($4)
		ORDER BY location FOR UPDATE`, args...)
	if err != nil {
		return nil, fmt.Errorf("package lists: %w", err)
	}
	known, err := scanPackageLists(rows)
	if err != nil {
		return nil, fmt.Errorf("package lists: %w", err)
	}
	return known, nil
}

// prunePackageLinks removes, in the files of a list, the packages of its own
// source that it does not name (written are the links it does). A package a
// later dated list saw stays. Links from before sources were recorded are
// removed only by a full inventory, never by a partial list.
func prunePackageLinks(ctx context.Context, tx *sql.Tx, tenantID shared.ID, snap software.PackageSnapshot,
	files, written []string) (int, error) {
	var channel any
	if snap.Channel != "" {
		channel = snap.Channel
	}
	var removed int
	var changed, development []string
	if err := tx.QueryRowContext(ctx, `
		WITH gone AS (
			DELETE FROM asset_software
			WHERE tenant_id = $1 AND asset_id = $2 AND source = 'package'
			  AND location = ANY($3) AND id <> ALL($6::uuid[])
			  AND (channel = $4 OR (channel IS NULL AND NOT $5))
			  AND (observed_at IS NULL OR $7::timestamptz IS NULL OR observed_at <= $7::timestamptz)
			RETURNING location, dep_scope)
		SELECT count(*), COALESCE(array_agg(DISTINCT location), '{}'),
		       COALESCE(array_agg(DISTINCT location) FILTER (WHERE dep_scope = $8), '{}') FROM gone`,
		tenantID.String(), snap.AssetID.String(), pq.Array(files), channel, snap.Partial, pq.Array(written),
		listTimeArg(snap.ObservedAt), software.ScopeDevelopment).Scan(&removed, pq.Array(&changed), pq.Array(&development)); err != nil {
		return 0, fmt.Errorf("prune package links: %w", err)
	}
	if removed == 0 {
		return 0, nil
	}
	// With a package gone from the file, a complete list that may have named
	// it must not look like the proof. Only when the removing list is itself
	// the proof do the older ones stay. A development package proves nothing
	// at all: a scan setting can leave it out.
	if _, err := tx.ExecContext(ctx, `
		UPDATE asset_package_lists l SET complete_observed_at = NULL
		WHERE l.tenant_id = $1 AND l.asset_id = $2 AND l.complete_observed_at IS NOT NULL AND l.location = ANY($3)
		  AND (l.location = ANY($4) OR NOT $6 OR l.complete_observed_at > $5::timestamptz
			OR NOT EXISTS (SELECT 1 FROM asset_package_lists p
				WHERE p.tenant_id = $1 AND p.asset_id = $2 AND p.location = l.location AND p.channel = $7
				  AND p.complete_observed_at = $5::timestamptz))`,
		tenantID.String(), snap.AssetID.String(), pq.Array(changed), pq.Array(development), listTimeArg(snap.ObservedAt),
		snap.Complete && !snap.Partial, channel); err != nil {
		return 0, fmt.Errorf("package lists: %w", err)
	}
	return removed, nil
}

// mergePackageLists gives the kept asset the lists of the merged ones. Each
// time keeps its own newest value; a complete one counts only when every
// package of its list comes along under its source. Runs before the package
// links move: a package both assets have stays with the kept asset's source.
func mergePackageLists(ctx context.Context, tx *sql.Tx, tenantID, keepID string, mergeIDs []string) error {
	if _, err := tx.ExecContext(ctx, `
		UPDATE asset_package_lists l SET complete_observed_at = NULL
		WHERE l.tenant_id = $1 AND l.asset_id = ANY($3::uuid[]) AND l.complete_observed_at IS NOT NULL
		  AND EXISTS (
			SELECT 1 FROM asset_software m
			JOIN asset_software o ON o.tenant_id = m.tenant_id AND o.software_version_id = m.software_version_id
			 AND o.location = m.location AND o.asset_id <> m.asset_id
			 AND (o.asset_id = $2 OR o.asset_id = ANY($3::uuid[]))
			 AND o.channel IS DISTINCT FROM m.channel
			WHERE m.tenant_id = l.tenant_id AND m.asset_id = l.asset_id AND m.location = l.location
			  AND m.channel = l.channel)`,
		tenantID, keepID, pq.Array(mergeIDs)); err != nil {
		return fmt.Errorf("merge package lists: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		WITH moved AS (
			DELETE FROM asset_package_lists WHERE tenant_id = $1::uuid AND asset_id = ANY($3::uuid[])
			RETURNING channel, location, observed_at, complete_observed_at, imported_at, packages)
		INSERT INTO asset_package_lists AS l (tenant_id, asset_id, channel, location,
			observed_at, complete_observed_at, imported_at, packages)
		SELECT $1::uuid, $2::uuid, channel, location,
		       max(observed_at), max(complete_observed_at), max(imported_at), max(packages)
		FROM moved GROUP BY channel, location ORDER BY channel, location
		ON CONFLICT (tenant_id, asset_id, channel, location) DO UPDATE SET
			observed_at = GREATEST(l.observed_at, EXCLUDED.observed_at),
			complete_observed_at = GREATEST(l.complete_observed_at, EXCLUDED.complete_observed_at),
			imported_at = GREATEST(l.imported_at, EXCLUDED.imported_at),
			packages = GREATEST(l.packages, EXCLUDED.packages)`,
		tenantID, keepID, pq.Array(mergeIDs)); err != nil {
		return fmt.Errorf("merge package lists: %w", err)
	}
	return nil
}

// withdrawRestoredLists takes the proof from the restored lists that lost a
// package: its catalog entry is gone, so the row could not come back.
func withdrawRestoredLists(ctx context.Context, tx *sql.Tx, tenantID, assetID shared.ID) error {
	if _, err := tx.ExecContext(ctx, `
		UPDATE asset_package_lists l SET complete_observed_at = NULL
		WHERE l.tenant_id = $1::uuid AND l.asset_id = $2::uuid AND l.complete_observed_at IS NOT NULL
		  AND EXISTS (
			SELECT 1 FROM asset_deleted_links k
			WHERE k.tenant_id = $1::uuid AND k.asset_id = $2::uuid AND k.kind = 'asset_software'
			  AND k.row_data->>'location' = l.location
			  AND NOT EXISTS (SELECT 1 FROM asset_software s
				WHERE s.tenant_id = $1::uuid AND s.asset_id = $2::uuid AND s.id = (k.row_data->>'id')::uuid))`,
		tenantID.String(), assetID.String()); err != nil {
		return fmt.Errorf("failed to check restored package lists: %w", err)
	}
	return nil
}
