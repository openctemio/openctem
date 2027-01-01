package postgres

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// CreateNew stores, in one transaction, the assets whose name their
// organization does not have yet. An asset that is already there is left as it
// is: unlike UpsertBatch, nothing is merged or overwritten. Of two assets with
// one name in the batch the first is stored.
//
// stored names the assets that were written. refused names the new assets over
// the organization's asset limit, with the reason. An asset in neither was
// already there. On err nothing was written.
func (r *AssetRepository) CreateNew(ctx context.Context, assets []*asset.Asset) (map[shared.ID]bool, map[shared.ID]error, error) {
	kept, over, err := r.splitOverAssetLimit(ctx, assets)
	if err != nil {
		return nil, nil, err
	}
	refused := map[shared.ID]error{}
	if over != nil {
		for _, a := range assets {
			if over.Names[a.Name()] {
				refused[a.ID()] = over.Limit
			}
		}
	}
	if len(kept) == 0 {
		return map[shared.ID]bool{}, refused, nil
	}

	// The order every batched asset write locks rows in; a conflict that still
	// happens runs the transaction again.
	sorted := sortedAssetsForWrite(kept)
	var stored map[shared.ID]bool
	err = retryWriteConflict(ctx, func() error {
		var txErr error
		stored, txErr = r.insertNewAssets(ctx, sorted)
		return txErr
	})
	if err != nil {
		return nil, nil, err
	}
	return stored, refused, nil
}

func (r *AssetRepository) insertNewAssets(ctx context.Context, assets []*asset.Asset) (map[shared.ID]bool, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := setLocalStatementTimeout(ctx, tx, timeoutBatch); err != nil {
		return nil, err
	}

	stored := make(map[shared.ID]bool, len(assets))
	err = forEachStatementChunk(len(assets), assetUpsertColumnCount, 0, 0, func(start, end int) error {
		return insertNewAssetChunkTx(ctx, tx, assets[start:end], stored)
	})
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("failed to commit transaction: %w", err)
	}
	return stored, nil
}

func insertNewAssetChunkTx(ctx context.Context, tx *sql.Tx, chunk []*asset.Asset, stored map[shared.ID]bool) error {
	args := make([]any, 0, len(chunk)*assetUpsertColumnCount)
	for _, a := range chunk {
		rowArgs, err := assetUpsertArgs(a)
		if err != nil {
			return err
		}
		args = append(args, rowArgs...)
	}
	// Constant fragments and numbered placeholders; every value is a parameter.
	query := assetUpsertColumnsSQL() + "\nVALUES " + assetValuesPlaceholders(len(chunk)) + //nolint:gosec
		"\nON CONFLICT DO NOTHING\nRETURNING id"
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("failed to insert assets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var idStr string
		if err := rows.Scan(&idStr); err != nil {
			return fmt.Errorf("failed to scan inserted asset: %w", err)
		}
		id, err := shared.IDFromString(idStr)
		if err != nil {
			return fmt.Errorf("inserted asset id: %w", err)
		}
		stored[id] = true
	}
	return rows.Err()
}
