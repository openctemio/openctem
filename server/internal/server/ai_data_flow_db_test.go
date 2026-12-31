package server

import (
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// docs/specs/ai-triage-facts.md over the real wiring: a stored data flow is part of the
// question, a changed one makes another question, one of another commit is not sent,
// and another organization's finding is not there.
func TestAIQuestion_HoldsTheStoredDataFlow_DB(t *testing.T) {
	h := newXOStack(t)
	h.exec(`INSERT INTO tenant_ai_settings (tenant_id, source, provider, base_url, model, enabled_at, enabled_by, use_cases)
		VALUES ($1, 'own', 'openai_compatible', 'https://ai.example.com/v1', 'm1', now(), 'admin', '{"triage": {"mode": "suggest", "ceiling": "restricted", "min_confidence": 0.8,
			"restricted_for": {"connection": "own", "provider": "openai_compatible", "base_url": "https://ai.example.com/v1", "model": "m1"}}}')`, h.tenantA.String())
	const commit = "0123456789abcdef0123456789abcdef01234567"
	asset := shared.NewID().String()
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'repository')`, asset, h.tenantA.String(), "example.com/"+asset)
	finding := func() shared.ID {
		id := shared.NewID()
		h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, rule_id, message, title, severity, fingerprint, status, snippet, last_seen_commit)
			VALUES ($1::uuid, $2, $3, 'sast', 'tool', 'rule-1', 'Query built from input', 'Query built from input', 'medium', $1::text, 'confirmed', 'db.query(q)', $4)`,
			id.String(), h.tenantA.String(), asset, commit)
		return id
	}
	flow := func(id shared.ID, sha, code string) {
		row := shared.NewID().String()
		h.exec(`INSERT INTO finding_data_flows (id, finding_id, flow_index, importance, trace_hash, commit_sha) VALUES ($1, $2, 0, 'essential', 'h', $3)`, row, id.String(), sha)
		h.exec(`INSERT INTO finding_flow_locations (id, data_flow_id, step_index, location_type, file_path, start_line, end_line, context_snippet, context_start_line)
			VALUES ($1, $2, 0, 'sink', 'lib/input.js', 5, 5, $3, 4)`, shared.NewID().String(), row, "function clean(v) {\n"+code+"\n}")
	}
	describe := func(org shared.ID, ids ...shared.ID) []aicheck.Item {
		t.Helper()
		items, err := h.services.AITriage.DescribeForCheck(t.Context(), org, ids)
		if err != nil {
			t.Fatal(err)
		}
		return items
	}

	a, b, old, none := finding(), finding(), finding(), finding()
	flow(a, commit, "return trim(v)")
	flow(b, commit, "return quote(v)")
	flow(old, "fedcba9876543210fedcba9876543210fedcba98", "return trim(v) // and a long line that would be seen in the size of the question if it were sent")
	items := describe(h.tenantA, a, b, old, none)
	if len(items) != 4 {
		t.Fatalf("%d items", len(items))
	}
	if items[0].Tokens <= items[3].Tokens || items[0].Input == items[1].Input || items[0].Input == items[3].Input {
		t.Errorf("the data flow is not in the question: %+v", items)
	}
	h.exec(`UPDATE finding_data_flows SET commit_sha = $2 WHERE finding_id = $1`, old.String(), commit)
	if now := describe(h.tenantA, old)[0]; now.Tokens <= items[2].Tokens {
		t.Errorf("a data flow of another commit was sent: %d tokens, %d when it is of this one", items[2].Tokens, now.Tokens)
	}
	if got := describe(h.tenantB, a); len(got) != 0 {
		t.Errorf("another organization gets %+v", got)
	}

	// What the two reads cost, for the record.
	var with, without []shared.ID
	for range 100 {
		id := finding()
		flow(id, commit, "return trim(v)")
		with, without = append(with, id), append(without, finding())
	}
	for name, ids := range map[string][]shared.ID{"with": with, "without": without} {
		start := time.Now()
		describe(h.tenantA, ids...)
		t.Logf("100 findings %s a data flow: %s", name, time.Since(start))
	}
}
