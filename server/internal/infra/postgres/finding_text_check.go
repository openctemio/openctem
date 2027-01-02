package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pentesttext"
)

// textCheckBatch is how many texts CheckTextsForPlatform reads at once.
const textCheckBatch = 200

// noteTextCheck records whether the description just saved hides a value, so a
// search can use it at once. The digest is of the text that was checked, not
// of the row: a write in between makes it "not checked". A failure is no
// failure of the save: the finding is not searched by its description until
// the finding-text-checks controller has read it.
func (r *FindingRepository) noteTextCheck(ctx context.Context, f *vulnerability.Finding, metadata []byte) {
	if !f.Source().IsHandwritten() {
		return
	}
	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO finding_text_checks (finding_id, tenant_id, digest, hides_values)
		SELECT f.id, f.tenant_id, `+vulnerability.TextDigestSQL("$3::text", "$4::text", "$5::jsonb")+`, $6
		FROM findings f WHERE f.tenant_id = $1 AND f.id = $2
		ON CONFLICT (finding_id) DO UPDATE SET digest = EXCLUDED.digest, hides_values = EXCLUDED.hides_values, checked_at = now()`,
		f.TenantID().String(), f.ID().String(), nullString(f.Description()), f.Message(), metadata,
		textHides(f.ID(), f.Description(), f.Message(), metadata)); err != nil {
		slog.Warn("finding text check not stored", "finding_id", f.ID().String(), "error", logger.SanitizeError(err))
	}
}

func textHides(id shared.ID, description, message string, metadata []byte) bool {
	var meta map[string]any
	if len(metadata) > 0 && json.Unmarshal(metadata, &meta) != nil {
		return true
	}
	return pentesttext.DescriptionHides(id, description, message, meta)
}

// CheckTextsForPlatform checks the handwritten findings of every organization
// whose text was never checked or changed since (an import, a merge, rows
// older than the check) and returns how many it read. Findings are only read;
// a text that changes meanwhile stays "not checked" and is read next time.
func (r *FindingRepository) CheckTextsForPlatform(ctx context.Context) (int, error) {
	digest := vulnerability.TextDigestSQL("f.description", "f.message", "f.metadata")
	var ids []string
	err := withStatementTimeout(ctx, r.db.DB, timeoutBatch, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `
			SELECT COALESCE(array_agg(f.id::text), '{}')
			FROM findings f LEFT JOIN finding_text_checks c ON c.finding_id = f.id AND c.tenant_id = f.tenant_id
			WHERE f.source IN `+vulnerability.HandwrittenSourcesSQL+` AND f.description <> ''
			  AND c.digest IS DISTINCT FROM `+digest).Scan(pq.Array(&ids))
	})
	if err != nil {
		return 0, fmt.Errorf("find texts to check: %w", err)
	}
	done := 0
	for len(ids) > 0 {
		batch := ids[:min(textCheckBatch, len(ids))]
		ids = ids[len(batch):]
		n, err := r.checkTextsForPlatform(ctx, batch, digest)
		if err != nil {
			return done, err
		}
		done += n
	}
	return done, nil
}

func (r *FindingRepository) checkTextsForPlatform(ctx context.Context, batch []string, digest string) (int, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT f.id, f.description, COALESCE(f.message, ''), f.metadata, `+digest+`
		FROM findings f WHERE f.id = ANY($1::uuid[]) AND f.source IN `+vulnerability.HandwrittenSourcesSQL+` AND f.description <> ''`,
		pq.Array(batch))
	if err != nil {
		return 0, fmt.Errorf("read texts to check: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var ids, digests []string
	var hides []bool
	for rows.Next() {
		var id, description, message, sum string
		var metadata []byte
		if err := rows.Scan(&id, &description, &message, &metadata, &sum); err != nil {
			return 0, fmt.Errorf("read text to check: %w", err)
		}
		fid, err := shared.IDFromString(id)
		if err != nil {
			return 0, fmt.Errorf("finding id: %w", err)
		}
		ids, digests = append(ids, id), append(digests, sum)
		hides = append(hides, textHides(fid, description, message, metadata))
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("read texts to check: %w", err)
	}
	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO finding_text_checks (finding_id, tenant_id, digest, hides_values)
		SELECT f.id, f.tenant_id, d.digest, d.hides
		FROM unnest($1::uuid[], $2::text[], $3::boolean[]) AS d(id, digest, hides) JOIN findings f ON f.id = d.id
		ORDER BY f.id
		ON CONFLICT (finding_id) DO UPDATE SET digest = EXCLUDED.digest, hides_values = EXCLUDED.hides_values, checked_at = now()`,
		pq.Array(ids), pq.Array(digests), pq.Array(hides)); err != nil {
		return 0, fmt.Errorf("store text checks: %w", err)
	}
	return len(ids), nil
}
