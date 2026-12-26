package postgres

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/leakedsecretpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/credential"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// leakedClearFieldsBatch bounds how many rows one transaction rewrites.
const leakedClearFieldsBatch = 200

// holdsClearField selects leaked accounts that hold a readable free field
// which is not on the list of harmless ones ($1 names, $2 longest value, $3
// the mask). It says in SQL what credential.SealStoredExtra checks in Go.
const holdsClearField = `event_type = 'credential_leaked' AND EXISTS (
		SELECT 1 FROM jsonb_each(CASE WHEN jsonb_typeof(details) = 'object' THEN details ELSE '{}'::jsonb END) f
		WHERE f.key LIKE 'extra\_%'
		  AND f.key NOT IN ('extra_enc_scheme', 'extra_sealed_fields')
		  AND NOT (f.key = 'extra_enc' AND details ? 'extra_enc_scheme')
		  AND f.value <> to_jsonb($3::text)
		  AND NOT (substr(f.key, 7) = ANY($1::text[])
		           AND (jsonb_typeof(f.value) IN ('number', 'boolean')
		                OR (jsonb_typeof(f.value) = 'string' AND octet_length(f.value #>> '{}') <= $2::int))))`

func clearFieldArgs(more ...any) []any {
	return append([]any{pq.Array(credential.ReadableExtraNames()), credential.MaxReadableExtra, credential.RedactedValue}, more...)
}

// RowQuerier is a connection or a transaction.
type RowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// CountLeakedClearFields counts, over all organizations, the leaked accounts
// that hold extra fields in clear text. It reads only, and returns numbers.
func CountLeakedClearFields(ctx context.Context, q RowQuerier) (leakedsecretpolicy.ClearFields, error) {
	var n leakedsecretpolicy.ClearFields
	err := q.QueryRowContext(ctx, `SELECT count(*), count(DISTINCT tenant_id) FROM exposure_events WHERE `+holdsClearField,
		clearFieldArgs()...).Scan(&n.Accounts, &n.Organizations)
	if err != nil {
		return leakedsecretpolicy.ClearFields{}, fmt.Errorf("count leaked accounts with readable fields: %w", err)
	}
	return n, nil
}

// LeakedClearFields counts and encrypts the readable fields of old leaked
// accounts.
type LeakedClearFields struct {
	db *sql.DB
	p  *credential.SecretProtector
}

// NewLeakedClearFields creates the store.
func NewLeakedClearFields(db *sql.DB, p *credential.SecretProtector) *LeakedClearFields {
	return &LeakedClearFields{db: db, p: p}
}

// CanEncrypt reports whether a platform key is configured.
func (s *LeakedClearFields) CanEncrypt() bool { return s.p != nil && s.p.Encrypts() }

// Count counts the rows.
func (s *LeakedClearFields) Count(ctx context.Context) (leakedsecretpolicy.ClearFields, error) {
	return CountLeakedClearFields(ctx, s.db)
}

// Encrypt encrypts the fields in batches until none is left or budget is
// used; at least one batch runs. A row another run holds is left to it. It
// returns how many rows were rewritten and how many were skipped because their
// sealed fields cannot be opened. Finished batches stay when a later one fails.
func (s *LeakedClearFields) Encrypt(ctx context.Context, budget time.Duration) (done, skipped int, err error) {
	if !s.CanEncrypt() {
		return 0, 0, credential.ErrNoEncryptionKey
	}
	end := time.Now().Add(budget)
	after := shared.ID{}.String()
	for {
		b, err := s.encryptBatch(ctx, after)
		if err != nil {
			return done, skipped, err
		}
		done, skipped, after = done+b.done, skipped+b.skipped, b.last
		if b.done+b.skipped < leakedClearFieldsBatch || !time.Now().Before(end) {
			return done, skipped, nil
		}
	}
}

type clearFieldsBatch struct {
	done, skipped int
	last          string
}

func (s *LeakedClearFields) encryptBatch(ctx context.Context, after string) (clearFieldsBatch, error) {
	out := clearFieldsBatch{last: after}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return out, fmt.Errorf("begin encrypting leaked account fields: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	batch, err := selectClearFields(ctx, tx, after)
	if err != nil {
		return out, err
	}
	for _, row := range batch {
		out.last = row.id
		tid, err := shared.IDFromString(row.tenantID)
		if err != nil {
			return out, fmt.Errorf("tenant of exposure %s: %w", row.id, err)
		}
		changed, err := s.p.SealStoredExtra(tid, row.details)
		if errors.Is(err, credential.ErrSecretUnreadable) || (err == nil && !changed) {
			out.skipped++
			continue
		}
		if err != nil {
			return out, fmt.Errorf("encrypt fields of exposure %s: %w", row.id, err)
		}
		raw, err := json.Marshal(row.details)
		if err != nil {
			return out, fmt.Errorf("encode details of exposure %s: %w", row.id, err)
		}
		// Only the details change. (A trigger moves updated_at, as on every
		// update; state, last seen and history stay.)
		if _, err := tx.ExecContext(ctx, `UPDATE exposure_events SET details = $1 WHERE id = $2 AND tenant_id = $3`, raw, row.id, row.tenantID); err != nil {
			return out, fmt.Errorf("update exposure %s: %w", row.id, err)
		}
		out.done++
	}
	if err := tx.Commit(); err != nil {
		return clearFieldsBatch{last: after}, fmt.Errorf("commit encrypted leaked account fields: %w", err)
	}
	return out, nil
}

func selectClearFields(ctx context.Context, tx *sql.Tx, after string) ([]pendingSecretRow, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, tenant_id, details FROM exposure_events
		WHERE id > $4::uuid AND `+holdsClearField+`
		ORDER BY id LIMIT $5 FOR UPDATE SKIP LOCKED`, clearFieldArgs(after, leakedClearFieldsBatch)...)
	if err != nil {
		return nil, fmt.Errorf("select leaked accounts with readable fields: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []pendingSecretRow
	for rows.Next() {
		var row pendingSecretRow
		var raw []byte
		if err := rows.Scan(&row.id, &row.tenantID, &raw); err != nil {
			return nil, fmt.Errorf("scan leaked account: %w", err)
		}
		// A long number keeps every digit.
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&row.details); err != nil {
			return nil, fmt.Errorf("decode details of exposure %s: %w", row.id, err)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}
