package integration

// Re-seen after a decision (docs/architecture/deduplication.md, "Seen again
// after a decision"): a decided finding seen again counts each sighting and
// its last time; an open finding never counts; a new decision starts again
// at 0.

import (
	"context"
	"database/sql"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestDecisionSeenCounter(t *testing.T) {
	r := newCIRig(t)
	ctx := context.Background()
	cfg := r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
	host := strings.TrimPrefix(r.idp.url, "https://")
	repoName := strings.ToLower(host) + "/acme/api"
	n := 0
	run := func(findings ...ctis.Finding) {
		t.Helper()
		n++
		sha := strings.Repeat(string(rune('0'+n%10)), 40)
		_, ex := r.post("/api/v1/ci/oidc/exchange", "", map[string]string{"tenant_id": r.tenant.String(),
			"id_token": r.idp.token(t, cfg.Audience, "acme/api", "main", sha, map[string]any{"job_id": sha[:6]})})
		id, tok := ex["run_id"].(string), ex["token"].(string)
		if id == "" {
			t.Fatalf("exchange: %v", ex)
		}
		if resp, up := r.upload(id, tok, ciReport(repoName, findings...)); resp.StatusCode != http.StatusAccepted {
			t.Fatalf("upload: %d %v", resp.StatusCode, up)
		}
		r.post("/api/v1/ci/runs/"+id+"/evaluate", tok, map[string]any{})
	}
	state := func() (int, sql.NullTime) {
		t.Helper()
		var c int
		var at sql.NullTime
		if err := r.db.QueryRowContext(ctx, `SELECT decision_seen_count, decision_last_seen_at FROM findings
			WHERE tenant_id = $1 AND rule_id = 'py.cmdi'`, r.tenant.String()).Scan(&c, &at); err != nil {
			t.Fatal(err)
		}
		return c, at
	}
	setStatus := func(s string) {
		t.Helper()
		if _, err := r.db.ExecContext(ctx, `UPDATE findings SET status = $2 WHERE tenant_id = $1 AND rule_id = 'py.cmdi'`,
			r.tenant.String(), s); err != nil {
			t.Fatal(err)
		}
	}
	f := sastWithCode("Command injection", "py.cmdi", "app/run.py", 10, "os.system(cmd)")

	run(f)
	run(f)
	if c, at := state(); c != 0 || at.Valid {
		t.Fatalf("an open finding counted re-sightings: %d %v", c, at)
	}
	setStatus("false_positive")
	run(f)
	run(f)
	if c, at := state(); c != 2 || !at.Valid {
		t.Fatalf("after the decision: %d sightings (last %v), want 2", c, at)
	}
	// Reopened and decided again: the new decision starts at 0.
	setStatus("confirmed")
	run(f)
	if c, _ := state(); c != 2 {
		t.Fatalf("an open sighting changed the count: %d", c)
	}
	setStatus("accepted")
	if c, at := state(); c != 0 || at.Valid {
		t.Fatalf("a new decision kept the old count: %d %v", c, at)
	}
	run(f)
	if c, _ := state(); c != 1 {
		t.Fatalf("after the second decision: %d, want 1", c)
	}
	// The finding read carries the counter (the API's decision_seen_count).
	var id string
	if err := r.db.QueryRowContext(ctx, `SELECT id FROM findings WHERE tenant_id = $1 AND rule_id = 'py.cmdi'`, r.tenant.String()).Scan(&id); err != nil {
		t.Fatal(err)
	}
	got, err := postgres.NewFindingRepository(r.db).GetByID(ctx, r.tenant, shared.MustIDFromString(id))
	if err != nil {
		t.Fatal(err)
	}
	if got.DecisionSeenCount() != 1 || got.DecisionLastSeenAt() == nil {
		t.Fatalf("finding read: %d %v", got.DecisionSeenCount(), got.DecisionLastSeenAt())
	}
}
