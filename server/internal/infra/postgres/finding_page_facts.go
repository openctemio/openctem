package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// A list shows more of a finding than its own row holds. Everything of that
// kind is read for the whole page in one statement: each part selects a
// finding id and a JSON object with some of the fields of
// vulnerability.FindingPageFacts, by their Go names. A new fact is a new part,
// not a new statement.

// turnFactsSQL answers a waiting status request and a retest within its time.
func turnFactsSQL(tenant, ids string) []string {
	return []string{
		`SELECT finding_id, json_build_object('RequestWaiting', true) FROM finding_status_approvals
			WHERE tenant_id = ` + tenant + ` AND finding_id = ANY(` + ids + `) AND status = 'pending'`,
		`SELECT finding_id, json_build_object('RetestRunning', true) FROM finding_retests
			WHERE tenant_id = ` + tenant + ` AND finding_id = ANY(` + ids + `) AND status = 'pending' AND deadline_at > now()`,
	}
}

// FindingPageFactsWhere reads the facts of ids, findings the caller has just
// read. A finding marked as a duplicate of one of them counts when it matches
// the compiled visibility filter w, so one the caller cannot read does not.
// Ids with nothing are absent. An empty page sends the statement too, so a
// read's statement count does not depend on its rows.
func (r *FindingRepository) FindingPageFactsWhere(ctx context.Context, w *filterspec.Where, tenantID shared.ID, ids []shared.ID) (map[shared.ID]vulnerability.FindingPageFacts, error) {
	if err := checkFindingWhere(w); err != nil {
		return nil, err
	}
	page, tenant := "$"+strconv.Itoa(w.NextArg)+"::uuid[]", "$"+strconv.Itoa(w.NextArg+1)+"::uuid"
	parts := append([]string{
		"SELECT duplicate_of, json_build_object('Duplicates', COUNT(*)) FROM findings WHERE " + w.SQL +
			" AND duplicate_of = ANY(" + page + ") GROUP BY duplicate_of",
	}, turnFactsSQL(tenant, page)...)
	parts = append(parts, peopleFactsSQL(tenant, page)...)
	return r.readPageFacts(ctx, parts, append(append([]any{}, w.Args...), idArray(ids), tenantID.String())...)
}

// TurnSignals says which of ids have a waiting status request and which a
// retest within its time. Ids with neither are left out.
func (r *FindingRepository) TurnSignals(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]vulnerability.FindingTurnSignals, error) {
	facts, err := r.readPageFacts(ctx, turnFactsSQL("$1::uuid", "$2::uuid[]"), tenantID.String(), idArray(ids))
	if err != nil {
		return nil, err
	}
	out := make(map[shared.ID]vulnerability.FindingTurnSignals, len(facts))
	for id, f := range facts {
		out[id] = f.FindingTurnSignals
	}
	return out, nil
}

func (r *FindingRepository) readPageFacts(ctx context.Context, parts []string, args ...any) (map[shared.ID]vulnerability.FindingPageFacts, error) {
	rows, err := r.db.QueryContext(ctx, "("+strings.Join(parts, ") UNION ALL (")+")", args...)
	if err != nil {
		return nil, fmt.Errorf("read page facts: %w", err)
	}
	defer rows.Close()
	out := map[shared.ID]vulnerability.FindingPageFacts{}
	for rows.Next() {
		var id shared.ID
		var fact []byte
		if err := rows.Scan(&id, &fact); err != nil {
			return nil, fmt.Errorf("scan page fact: %w", err)
		}
		f := out[id]
		dec := json.NewDecoder(bytes.NewReader(fact))
		dec.DisallowUnknownFields() // a renamed field must not lose its fact
		if err := dec.Decode(&f); err != nil {
			return nil, fmt.Errorf("decode page fact: %w", err)
		}
		out[id] = f
	}
	return out, rows.Err()
}
