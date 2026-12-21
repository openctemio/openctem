package postgres

// Owner confirmation answers (docs/architecture/owner-confirmation.md): one
// person's "mine" or "not mine" for one asset, stored in one transaction with
// the checks that decide whether they may answer. Every statement is pinned to
// the tenant the caller belongs to. Owners are read, never written.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/ownerconfirm"
)

// The facts that decide an answer: the asset's name, whether it is eligible,
// the row's state, and whether the caller is a listed owner (as a user, or as
// a member of an owner group of the tenant).
var ownerConfirmationFactsSQL = `
SELECT a.name, ` + assetlist.OwnerConfirmationEligibleSQL("a") + `, COALESCE(c.state, ''),
	EXISTS (SELECT 1 FROM asset_owners ao WHERE ao.asset_id = a.id AND (
		(ao.user_id = $3 AND ao.user_id IN (SELECT user_id FROM tenant_members WHERE tenant_id = $1))
		OR (ao.group_id IN (SELECT id FROM groups WHERE tenant_id = $1)
			AND ao.group_id IN (SELECT gm.group_id FROM group_members gm WHERE gm.user_id = $3
				AND (gm.expires_at IS NULL OR gm.expires_at > now())))))
FROM assets a
LEFT JOIN asset_owner_confirmations c ON c.tenant_id = a.tenant_id AND c.asset_id = a.id
WHERE a.tenant_id = $1 AND a.id = $2 AND a.deleted_at IS NULL`

const ownerConfirmationMineSQL = `
INSERT INTO asset_owner_confirmations AS f (tenant_id, asset_id, state, confirmed_at, answered_at, answered_by, answer_note, updated_at)
VALUES ($1, $2, 'confirmed', now(), now(), $3, NULLIF($4, ''), now())
ON CONFLICT (tenant_id, asset_id) DO UPDATE
	SET state = 'confirmed', confirmed_at = now(), answered_at = now(), answered_by = $3,
		answer_note = NULLIF($4, ''), requested_at = NULL, updated_at = now()`

const ownerConfirmationNotMineSQL = `
INSERT INTO asset_owner_confirmations AS f (tenant_id, asset_id, state, answered_at, answered_by, answer_note, updated_at)
VALUES ($1, $2, 'disputed', now(), $3, NULLIF($4, ''), now())
ON CONFLICT (tenant_id, asset_id) DO UPDATE
	SET state = 'disputed', answered_at = now(), answered_by = $3, answer_note = NULLIF($4, ''), updated_at = now()`

// Answer stores one answer when the caller may give it. The order of the
// verdicts is: no such asset in the tenant, not a listed owner and not an
// administrator (forbidden), nothing to confirm (not eligible and no row).
func (r *OwnerConfirmationRepository) Answer(ctx context.Context, p ownerconfirm.AnswerParams) (out ownerconfirm.AnswerOutcome, err error) {
	defer func() { err = queueBatchTimeout(ctx, err) }()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "SET LOCAL statement_timeout = 10000"); err != nil {
		return out, err
	}
	var eligible, isOwner bool
	err = tx.QueryRowContext(ctx, ownerConfirmationFactsSQL, p.TenantID, p.AssetID, p.UserID).
		Scan(&out.AssetName, &eligible, &out.Previous, &isOwner)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		out.Result = ownerconfirm.ResultNotFound
		return out, nil
	case err != nil:
		return out, fmt.Errorf("owner confirmation facts: %w", err)
	}
	if !isOwner && !p.CanWrite {
		out.Result = ownerconfirm.ResultForbidden
		return out, nil
	}
	if !eligible && out.Previous == "" {
		out.Result = ownerconfirm.ResultNothing
		return out, nil
	}
	q := ownerConfirmationNotMineSQL
	if p.Mine {
		q = ownerConfirmationMineSQL
	}
	if _, err := tx.ExecContext(ctx, q, p.TenantID, p.AssetID, p.UserID, p.Note); err != nil {
		return out, fmt.Errorf("owner confirmation answer: %w", err)
	}
	if !p.Mine {
		rows, err := tx.QueryContext(ctx, `
			SELECT ao.user_id::text FROM asset_owners ao
			WHERE ao.asset_id = $2 AND ao.user_id IS NOT NULL
				AND EXISTS (SELECT 1 FROM assets a WHERE a.id = ao.asset_id AND a.tenant_id = $1)
				AND ao.user_id IN (SELECT user_id FROM tenant_members WHERE tenant_id = $1 AND status = 'active')`,
			p.TenantID, p.AssetID)
		if err != nil {
			return out, fmt.Errorf("owner confirmation owners: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return out, err
			}
			out.OwnerUserIDs = append(out.OwnerUserIDs, id)
		}
		if err := rows.Err(); err != nil {
			return out, err
		}
	}
	if err := tx.Commit(); err != nil {
		return out, err
	}
	out.Result = ownerconfirm.ResultAnswered
	return out, nil
}
