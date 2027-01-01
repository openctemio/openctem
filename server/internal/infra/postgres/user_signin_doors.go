package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/user"
)

var _ user.SignInDoors = (*UserRepository)(nil)

// SignInStanding reads what placing a try needs, in one statement.
func (r *UserRepository) SignInStanding(ctx context.Context, id shared.ID, networkKey []byte) (user.SignInStanding, error) {
	var changed sql.NullTime
	var out user.SignInStanding
	err := r.db.QueryRowContext(ctx, `
		SELECT u.credentials_changed_at,
		       EXISTS (SELECT 1 FROM sign_in_doors d
		               WHERE d.user_id = u.id AND d.kind = 'network' AND d.door_key = $2
		                 AND d.signed_in_at > NOW() - make_interval(secs => $3::float8))
		FROM users u WHERE u.id = $1`,
		id.String(), networkKey, user.KnownNetworkAge.Seconds()).Scan(&changed, &out.KnownNetwork)
	if errors.Is(err, sql.ErrNoRows) {
		return user.SignInStanding{}, nil
	}
	if err != nil {
		return user.SignInStanding{}, fmt.Errorf("sign-in standing: %w", err)
	}
	if changed.Valid {
		out.CredentialsChangedAt = &changed.Time
	}
	return out, nil
}

// doorCountSQL is a door's failures that still count (user.AgedFailures over a
// sign_in_doors row) plus this one; $4 is the limit.
var doorCountSQL = `(GREATEST(0, d.failures - $4::bigint * GREATEST(0, floor(
	extract(epoch FROM NOW() - GREATEST(d.last_failed_at, d.locked_until)) / ` +
	strconv.Itoa(int(user.FailureAgeStep.Seconds())) + `))::bigint)::int + 1)`

// doorLockSQL is user.LockoutAfter over count: the new locked_until, or keep.
// $4 limit, $5 base seconds, $6 cap seconds, $7 doublings.
func doorLockSQL(count, keep string) string {
	return `CASE WHEN ` + count + ` >= $4::int AND ` + count + ` % $4::int = 0
		THEN NOW() + make_interval(secs => LEAST($5::float8 * power(2, LEAST(` + count + ` / $4::int - 1, $7::int)), $6::float8))
		ELSE ` + keep + ` END`
}

// TrySignIn counts a try in its door, and for an unknown place in the
// account's shared count, and commits only a wrong try that was within every
// limit. Both statements run for every try of an unknown place, whatever the
// first one answered.
func (r *UserRepository) TrySignIn(ctx context.Context, id shared.ID, t user.DoorTry) (bool, error) {
	limit := max(t.Rule.MaxAttempts, 1)
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin sign-in count: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	open, err := wroteRow(tx.ExecContext(ctx, `
		INSERT INTO sign_in_doors AS d (user_id, kind, door_key, failures, locked_until, last_failed_at, last_failed_reason, updated_at)
		SELECT u.id, $2, $3, 1, `+doorLockSQL("1", "NULL::timestamptz")+`, NOW(), NULLIF($8::text, ''), NOW()
		FROM users u WHERE u.id = $1
		ON CONFLICT (user_id, kind, door_key) DO UPDATE SET
		    failures = `+doorCountSQL+`,
		    locked_until = `+doorLockSQL(doorCountSQL, "d.locked_until")+`,
		    last_failed_at = NOW(), last_failed_reason = NULLIF($8::text, ''), updated_at = NOW()
		WHERE d.locked_until IS NULL OR d.locked_until <= NOW()`,
		id.String(), t.Door.Kind, t.Door.Key,
		limit, t.Rule.Lockout.Seconds(), user.MaxLockoutDuration.Seconds(), user.LockoutMaxDoublings, t.Rule.Reason))
	if err != nil {
		return false, fmt.Errorf("count sign-in try: %w", err)
	}

	if t.Unknown {
		count := `(` + agedFailuresSQL("$2::int") + ` + 1)`
		within, err := wroteRow(tx.ExecContext(ctx, `
			UPDATE users
			SET failed_login_attempts = `+count+`,
			    locked_until = CASE
			        WHEN `+count+` >= $2::int AND `+count+` % $2::int = 0
			        THEN NOW() + make_interval(secs => LEAST(
			            $3::float8 * power(2, LEAST(`+count+` / $2::int - 1, $5::int)),
			            $4::float8))
			        ELSE locked_until
			    END,
			    last_failed_login_at = NOW(),
			    last_failed_login_reason = NULLIF($6::text, ''),
			    updated_at = NOW()
			WHERE id = $1 AND (locked_until IS NULL OR locked_until <= NOW())`,
			id.String(), limit*user.SharedSignInFactor, (t.Rule.Lockout * user.SharedSignInFactor).Seconds(),
			user.MaxLockoutDuration.Seconds(), user.LockoutMaxDoublings, t.Rule.Reason))
		if err != nil {
			return false, fmt.Errorf("count sign-in try of the account: %w", err)
		}
		open = open && within
	}

	if !open || t.Right {
		return open, nil
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit sign-in count: %w", err)
	}
	return true, nil
}

func wroteRow(res sql.Result, err error) (bool, error) {
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// SignInLock is when the door, and for an unknown place the account's shared
// count, opens again.
func (r *UserRepository) SignInLock(ctx context.Context, id shared.ID, door user.Door, unknown bool) (*time.Time, error) {
	var until sql.NullTime
	err := r.db.QueryRowContext(ctx, `
		SELECT GREATEST(
		    (SELECT locked_until FROM sign_in_doors
		      WHERE user_id = $1 AND kind = $2 AND door_key = $3 AND locked_until > NOW()),
		    (SELECT locked_until FROM users WHERE id = $1 AND $4::bool AND locked_until > NOW()))`,
		id.String(), door.Kind, door.Key, unknown).Scan(&until)
	if err != nil {
		return nil, fmt.Errorf("sign-in lock: %w", err)
	}
	if !until.Valid {
		return nil, nil
	}
	return &until.Time, nil
}

// ClearSignInDoor ends one door's count and pause.
func (r *UserRepository) ClearSignInDoor(ctx context.Context, id shared.ID, door user.Door) error {
	if _, err := r.db.ExecContext(ctx, `
		UPDATE sign_in_doors SET failures = 0, locked_until = NULL, updated_at = NOW()
		WHERE user_id = $1 AND kind = $2 AND door_key = $3`,
		id.String(), door.Kind, door.Key); err != nil {
		return fmt.Errorf("clear sign-in count: %w", err)
	}
	return nil
}

// SignedIn records a completed sign-in in one transaction, and drops the
// account's counts nobody touched for user.KnownNetworkAge.
func (r *UserRepository) SignedIn(ctx context.Context, id shared.ID, door user.Door, networkKey []byte) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin sign-in record: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		UPDATE sign_in_doors SET failures = 0, locked_until = NULL, updated_at = NOW()
		WHERE user_id = $1 AND kind = $2 AND door_key = $3`,
		id.String(), door.Kind, door.Key); err != nil {
		return fmt.Errorf("clear sign-in count: %w", err)
	}
	if len(networkKey) > 0 {
		if err := rememberNetwork(ctx, tx, id, networkKey); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM sign_in_doors WHERE user_id = $1 AND updated_at < NOW() - make_interval(secs => $2::float8)`,
		id.String(), user.KnownNetworkAge.Seconds()); err != nil {
		return fmt.Errorf("drop old sign-in counts: %w", err)
	}
	// The account row last: a try locks a door row before the account row.
	if _, err := tx.ExecContext(ctx,
		`UPDATE users SET last_login_at = NOW(), updated_at = NOW() WHERE id = $1`, id.String()); err != nil {
		return fmt.Errorf("record sign-in: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit sign-in record: %w", err)
	}
	return nil
}

// rememberNetwork marks the network known and keeps the newest
// user.KnownNetworksKept of them.
func rememberNetwork(ctx context.Context, tx *sql.Tx, id shared.ID, networkKey []byte) error {
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO sign_in_doors (user_id, kind, door_key, signed_in_at, updated_at)
		SELECT id, 'network', $2, NOW(), NOW() FROM users WHERE id = $1
		ON CONFLICT (user_id, kind, door_key)
		DO UPDATE SET signed_in_at = NOW(), updated_at = NOW()`, id.String(), networkKey); err != nil {
		return fmt.Errorf("remember network: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE sign_in_doors SET signed_in_at = NULL
		WHERE user_id = $1 AND kind = 'network' AND door_key IN (
		    SELECT door_key FROM sign_in_doors
		    WHERE user_id = $1 AND kind = 'network' AND signed_in_at IS NOT NULL
		    ORDER BY signed_in_at DESC, door_key OFFSET $2)`, id.String(), user.KnownNetworksKept); err != nil {
		return fmt.Errorf("bound known networks: %w", err)
	}
	// A row that marks no network and counts nothing says nothing.
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM sign_in_doors
		WHERE user_id = $1 AND kind = 'network' AND signed_in_at IS NULL AND failures = 0
		  AND (locked_until IS NULL OR locked_until <= NOW())`, id.String()); err != nil {
		return fmt.Errorf("drop forgotten networks: %w", err)
	}
	return nil
}

// DeleteStaleSignInDoors drops counts nobody touched for
// user.KnownNetworkAge: a network not seen that long is unknown anyway.
func (r *UserRepository) DeleteStaleSignInDoors(ctx context.Context) (int64, error) {
	res, err := r.db.ExecContext(ctx,
		`DELETE FROM sign_in_doors WHERE updated_at < NOW() - make_interval(secs => $1::float8)`,
		user.KnownNetworkAge.Seconds())
	if err != nil {
		return 0, fmt.Errorf("delete old sign-in counts: %w", err)
	}
	return res.RowsAffected()
}
