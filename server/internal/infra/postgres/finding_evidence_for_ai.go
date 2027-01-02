package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/lib/pq"

	evidencedom "github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// forAIBatch bounds the findings of one statement: a record can hold 256 KiB.
const forAIBatch = 20

// forAIFactsSQL reads the scanner's output and what a version check compared:
// the package version of the software catalog (a shared row or this tenant's
// own, never another tenant's), or the version match the platform made; and how
// many requests and answers are stored.
const forAIFactsSQL = `
	SELECT f.id, COALESCE(f.scanner_output, ''),
	       COALESCE(p.purl_type, ''),
	       COALESCE(p.name, f.metadata->'version_match'->>'product', ''),
	       COALESCE(sv.raw, f.metadata->'version_match'->>'version', ''),
	       COALESCE(f.metadata->'fixed_versions', '[]'::jsonb)::text,
	       COALESCE(v.fixed_versions, '{}'::text[]),
	       COALESCE(v.affected_versions, '[]'::jsonb)::text,
	       COALESCE(f.metadata->'version_match'->>'range', ''),
	       (SELECT count(*) FROM finding_evidence e
	        WHERE e.tenant_id = f.tenant_id AND e.finding_id = f.id AND e.retest_id IS NULL AND e.kind = 'http_exchange')
	FROM findings f
	LEFT JOIN software_versions sv ON sv.id = f.component_id AND (sv.tenant_id IS NULL OR sv.tenant_id = f.tenant_id)
	LEFT JOIN software_products p ON p.id = sv.product_id AND (p.tenant_id IS NULL OR p.tenant_id = f.tenant_id)
	LEFT JOIN vulnerabilities v ON v.id = f.vulnerability_id
	WHERE f.tenant_id = $1 AND f.id = ANY($2::uuid[])`

// forAIRecordsSQL reads the first records of each finding: the proof first,
// then the reader's order.
var forAIRecordsSQL = `
	SELECT ` + evidenceColumns + ` FROM (
		SELECT e.*,
		       row_number() OVER (PARTITION BY e.finding_id
		           ORDER BY (e.role = 'proof') DESC, e.position, e.created_at DESC, e.id DESC) AS place
		FROM finding_evidence e
		WHERE e.tenant_id = $1 AND e.finding_id = ANY($2::uuid[]) AND e.retest_id IS NULL
	) ranked
	WHERE place <= $3
	ORDER BY finding_id, place`

// ForAI returns what is stored about the tenant's findings for an AI model:
// the masked copy only. A finding of another tenant is not in the answer.
func (r *FindingEvidenceRepository) ForAI(ctx context.Context, tenantID shared.ID, findingIDs []shared.ID) (map[shared.ID]evidencedom.ForAI, error) {
	out := make(map[shared.ID]evidencedom.ForAI, len(findingIDs))
	for batch := range slices.Chunk(findingIDs, forAIBatch) {
		ids := make([]string, len(batch))
		for i, id := range batch {
			ids[i] = id.String()
		}
		if err := r.forAIFacts(ctx, tenantID, ids, out); err != nil {
			return nil, err
		}
		if err := r.forAIRecords(ctx, tenantID, ids, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// CountForAI is how many pieces of evidence are stored for one finding of the
// tenant, without those of a retest; the output of the scanner is one. A finding
// of another tenant has none.
func (r *FindingEvidenceRepository) CountForAI(ctx context.Context, tenantID, findingID shared.ID) (int, error) {
	facts := map[shared.ID]evidencedom.ForAI{}
	if err := r.forAIFacts(ctx, tenantID, []string{findingID.String()}, facts); err != nil {
		return 0, err
	}
	var n int
	if err := r.db.QueryRowContext(ctx, `SELECT count(*) FROM finding_evidence
		WHERE tenant_id = $1 AND finding_id = $2 AND retest_id IS NULL`, tenantID.String(), findingID.String()).Scan(&n); err != nil {
		return 0, fmt.Errorf("count finding evidence: %w", err)
	}
	if facts[findingID].Output != "" {
		n++
	}
	return n, nil
}

func (r *FindingEvidenceRepository) forAIFacts(ctx context.Context, tenantID shared.ID, ids []string, out map[shared.ID]evidencedom.ForAI) error {
	rows, err := r.db.QueryContext(ctx, forAIFactsSQL, tenantID.String(), pq.Array(ids))
	if err != nil {
		return fmt.Errorf("read finding facts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			id                          string
			rec                         evidencedom.ForAI
			pkg                         evidencedom.PackageFacts
			ownFixed, affected, matched string
			catalogFixed                pq.StringArray
		)
		if err := rows.Scan(&id, &rec.Output, &pkg.Ecosystem, &pkg.Name, &pkg.Installed, &ownFixed, &catalogFixed, &affected, &matched, &rec.Exchanges); err != nil {
			return fmt.Errorf("scan finding facts: %w", err)
		}
		fid, err := shared.IDFromString(id)
		if err != nil {
			return err
		}
		if pkg.Name != "" {
			// What the scanner said comes first; a value that is no list of
			// texts says nothing.
			if json.Unmarshal([]byte(ownFixed), &pkg.Fixed) != nil || len(pkg.Fixed) == 0 {
				pkg.Fixed = catalogFixed
			}
			pkg.Fixed = vulnerability.MatchedRangeFix(matched, pkg.Fixed)
			pkg.Affected = affectedRanges(affected, pkg.Name)
			if matched != "" {
				pkg.Affected = []string{matched}
			}
			rec.Package = &pkg
		}
		out[fid] = rec
	}
	return rows.Err()
}

// affectedRanges are the ranges the catalog gives for this package.
func affectedRanges(raw, name string) []string {
	var list []map[string]string
	if json.Unmarshal([]byte(raw), &list) != nil {
		return nil
	}
	var out []string
	for _, a := range list {
		if a["package"] != name {
			continue
		}
		switch from, to := a["introduced"], a["fixed"]; {
		case from != "" && to != "":
			out = append(out, "from "+from+" to before "+to)
		case to != "":
			out = append(out, "before "+to)
		case from != "":
			out = append(out, "from "+from)
		}
	}
	return out
}

func (r *FindingEvidenceRepository) forAIRecords(ctx context.Context, tenantID shared.ID, ids []string, out map[shared.ID]evidencedom.ForAI) error {
	rows, err := r.db.QueryContext(ctx, forAIRecordsSQL, tenantID.String(), pq.Array(ids), evidencedom.MaxForAI)
	if err != nil {
		return fmt.Errorf("read evidence records: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		rec, err := scanEvidence(rows)
		if err != nil {
			return err
		}
		have, ok := out[rec.FindingID]
		if !ok {
			continue // the finding went in between
		}
		rec.Item = rec.Shown()
		have.Items = append(have.Items, rec)
		out[rec.FindingID] = have
	}
	return rows.Err()
}
