package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// docs/specs/ai-triage-failed-try.md, R11: which answers count.
func TestAITriage_FailedAnswers_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "aianswers", "../../../migrations")
	ctx := context.Background()
	a, b := shared.NewID(), shared.NewID()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	add := func(org shared.ID, model, status, code string, ago time.Duration) {
		t.Helper()
		exec(`INSERT INTO ai_triage_results (tenant_id, finding_id, triage_type, status, llm_model, error_message, completed_at)
			SELECT $1::uuid, id, 'manual', $2, $3, NULLIF($4, ''), now() - $5 * interval '1 second' FROM findings WHERE tenant_id = $1::uuid`,
			org.String(), status, model, code, ago.Seconds())
	}
	for _, org := range []shared.ID{a, b} {
		asset := shared.NewID().String()
		exec(`INSERT INTO tenants (id, name, slug) VALUES ($1::uuid, $1::text, $1::text)`, org.String())
		exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'a.example.com', 'host')`, asset, org.String())
		exec(`INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status) VALUES ($1, $2, 'dast', 't', 'm', 'high', $3, 'new')`,
			org.String(), asset, org.String())
	}
	add(a, "small", "failed", "answer_incomplete", time.Minute)
	add(a, "small", "failed", "invalid_response", 2*time.Minute)
	add(a, "small", "completed", "", 3*time.Minute)
	add(a, "small", "failed", "provider_timeout", 4*time.Minute) // no answer
	add(a, "small", "failed", "answer_incomplete", 5*time.Minute)
	add(a, "small", "failed", "answer_incomplete", 40*24*time.Hour)
	add(a, "other", "failed", "answer_incomplete", time.Minute)
	add(b, "small", "failed", "answer_incomplete", time.Minute)

	repo := NewAITriageRepository(&DB{DB: db})
	codes := []string{"answer_incomplete", "invalid_response"}
	since := time.Now().Add(-30 * 24 * time.Hour)
	for last, want := range map[int]int{1: 1, 2: 2, 3: 2, 4: 3, 20: 3} {
		if got, err := repo.FailedAnswers(ctx, a, "small", codes, last, since); err != nil || got != want {
			t.Errorf("of the last %d: %d %v, want %d", last, got, err, want)
		}
	}
	if got, err := repo.FailedAnswers(ctx, b, "small", codes, 20, since); err != nil || got != 1 {
		t.Errorf("the other organization: %d %v, want 1", got, err)
	}
}
