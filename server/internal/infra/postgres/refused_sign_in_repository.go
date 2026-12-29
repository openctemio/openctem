package postgres

// Refused sign-ins by keyed hash of the address
// (docs/specs/refused-sign-ins-stay-visible.md). refused_sign_ins is a
// platform table: only the platform console reads it, never a tenant route.

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/refusedsignin"
)

// RefusedSignInRepository stores refused sign-ins.
type RefusedSignInRepository struct {
	db *DB
}

// NewRefusedSignInRepository creates the repository.
func NewRefusedSignInRepository(db *DB) *RefusedSignInRepository {
	return &RefusedSignInRepository{db: db}
}

var _ refusedsignin.Store = (*RefusedSignInRepository)(nil)

const refusedDayFormat = "2006-01-02"

// addRefusedSQL adds the groups of one day ($6). A known row always counts
// further; new ones enter, earliest first, while the day has room ($7). It
// returns the tries that found none.
const addRefusedSQL = `
WITH incoming AS (
	SELECT i.*, EXISTS (SELECT 1 FROM refused_sign_ins r
	                    WHERE r.address_key = i.address_key AND r.day = $6::date AND r.reason = i.reason) AS known
	FROM unnest($1::bytea[], $2::text[], $3::bigint[], $4::timestamptz[], $5::timestamptz[])
	     AS i(address_key, reason, tries, first_at, last_at)
), room AS (
	SELECT GREATEST($7::bigint - count(*), 0) AS free
	FROM refused_sign_ins WHERE day = $6::date AND reason <> 'not_kept'
), placed AS (
	SELECT i.*, i.known OR row_number() OVER (PARTITION BY i.known ORDER BY i.first_at, i.address_key, i.reason) <= room.free AS kept
	FROM incoming i CROSS JOIN room
), written AS (
	INSERT INTO refused_sign_ins (address_key, day, reason, tries, first_at, last_at)
	SELECT address_key, $6::date, reason, tries, first_at, last_at FROM placed WHERE kept
	ON CONFLICT (address_key, day, reason) DO UPDATE SET
		tries = refused_sign_ins.tries + EXCLUDED.tries,
		first_at = LEAST(refused_sign_ins.first_at, EXCLUDED.first_at),
		last_at = GREATEST(refused_sign_ins.last_at, EXCLUDED.last_at)
)
SELECT COALESCE(sum(tries) FILTER (WHERE NOT kept), 0)::bigint FROM placed`

// Add implements refusedsignin.Store. The lock makes servers that write at
// the same moment count each other's rows.
func (r *RefusedSignInRepository) Add(ctx context.Context, groups []refusedsignin.Group, notKept map[time.Time]int64, newRowsPerDay int) error {
	byDay := map[time.Time][]refusedsignin.Group{}
	for _, g := range groups {
		byDay[g.Day] = append(byDay[g.Day], g)
	}
	dropped := map[time.Time]int64{}
	for day, n := range notKept {
		dropped[day] += n
	}
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('refused_sign_ins'))`); err != nil {
			return fmt.Errorf("lock refused sign-ins: %w", err)
		}
		for day, gs := range byDay {
			n, err := addRefusedDay(ctx, tx, day, gs, newRowsPerDay)
			if err != nil {
				return err
			}
			dropped[day] += n
		}
		for day, n := range dropped {
			if n <= 0 {
				continue
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO refused_sign_ins (address_key, day, reason, tries, first_at, last_at)
				VALUES ('', $1::date, 'not_kept', $2, now(), now())
				ON CONFLICT (address_key, day, reason) DO UPDATE SET
					tries = refused_sign_ins.tries + EXCLUDED.tries, last_at = EXCLUDED.last_at`,
				day.Format(refusedDayFormat), n); err != nil {
				return fmt.Errorf("mark refused sign-ins not kept: %w", err)
			}
		}
		return nil
	})
}

func addRefusedDay(ctx context.Context, tx *sql.Tx, day time.Time, groups []refusedsignin.Group, newRowsPerDay int) (int64, error) {
	keys := make([][]byte, len(groups))
	reasons := make([]string, len(groups))
	tries := make([]int64, len(groups))
	first, last := make([]string, len(groups)), make([]string, len(groups))
	for i, g := range groups {
		keys[i] = g.Key[:]
		reasons[i], tries[i] = string(g.Reason), g.Tries
		first[i], last[i] = g.FirstAt.UTC().Format(time.RFC3339Nano), g.LastAt.UTC().Format(time.RFC3339Nano)
	}
	var dropped int64
	if err := tx.QueryRowContext(ctx, addRefusedSQL, pq.ByteaArray(keys), pq.Array(reasons), pq.Array(tries),
		pq.Array(first), pq.Array(last), day.Format(refusedDayFormat), newRowsPerDay).Scan(&dropped); err != nil {
		return 0, fmt.Errorf("add refused sign-ins: %w", err)
	}
	return dropped, nil
}

// ForKey implements refusedsignin.Store.
func (r *RefusedSignInRepository) ForKey(ctx context.Context, key refusedsignin.Key, since time.Time) ([]refusedsignin.Refused, bool, error) {
	day := since.Format(refusedDayFormat)
	var incomplete bool
	if err := r.db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM refused_sign_ins WHERE address_key = '' AND day >= $1::date)`, day).Scan(&incomplete); err != nil {
		return nil, false, fmt.Errorf("read refused sign-ins not kept: %w", err)
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT reason, sum(tries)::bigint, min(first_at), max(last_at)
		FROM refused_sign_ins
		WHERE address_key = $1 AND day >= $2::date
		GROUP BY reason
		ORDER BY max(last_at) DESC, reason`, key[:], day)
	if err != nil {
		return nil, false, fmt.Errorf("read refused sign-ins: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []refusedsignin.Refused
	for rows.Next() {
		var f refusedsignin.Refused
		if err := rows.Scan(&f.Reason, &f.Tries, &f.FirstAt, &f.LastAt); err != nil {
			return nil, false, fmt.Errorf("scan refused sign-ins: %w", err)
		}
		out = append(out, f)
	}
	return out, !incomplete, rows.Err()
}

// Purge implements refusedsignin.Store.
func (r *RefusedSignInRepository) Purge(ctx context.Context, before time.Time) (int64, error) {
	res, err := r.db.ExecContext(ctx, `DELETE FROM refused_sign_ins WHERE day < $1::date`, before.Format(refusedDayFormat))
	if err != nil {
		return 0, fmt.Errorf("purge refused sign-ins: %w", err)
	}
	return res.RowsAffected()
}
