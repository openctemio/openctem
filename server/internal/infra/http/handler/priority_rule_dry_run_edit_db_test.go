package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	appfinding "github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type editRunner struct {
	got *vulnerability.PriorityOverrideRule
}

func (*editRunner) DryRunRule(context.Context, shared.ID, *vulnerability.PriorityOverrideRule, int, int) (appfinding.DryRunResult, error) {
	return appfinding.DryRunResult{}, nil
}

func (e *editRunner) DryRunRuleEdit(_ context.Context, _ shared.ID, d *vulnerability.PriorityOverrideRule, _, _ int) (appfinding.DryRunResult, error) {
	e.got = d
	return appfinding.DryRunResult{Changed: 5, Released: 2}, nil
}

// The preview of an edit takes the saved rule of the caller's organization
// only: another organization's rule is not found.
func TestPriorityRuleDryRunEdit_DB(t *testing.T) {
	db := testdb.InZone(t, "UTC")
	ctx := context.Background()
	tenant, other, id := shared.NewID(), shared.NewID(), shared.NewID()
	for _, x := range []shared.ID{tenant, other} {
		if _, err := db.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1::uuid, 'dry run edit', 'dre-' || $1::text)`, x.String()); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id IN ($1, $2)`, tenant.String(), other.String())
	})
	if _, err := db.ExecContext(ctx, `INSERT INTO priority_override_rules (id, tenant_id, name, priority_class, conditions, is_active, evaluation_order)
		VALUES ($1, $2, 'r', 'P0', '[{"field":"is_in_kev","operator":"eq","value":true}]', true, 40)`, id.String(), tenant.String()); err != nil {
		t.Fatal(err)
	}
	run := &editRunner{}
	call := func(as shared.ID, extra string) *httptest.ResponseRecorder {
		h := NewPriorityRuleHandler(db, logger.NewNop())
		h.SetDryRunner(run)
		body := `{"priority_class":"P1","conditions":[{"field":"is_in_kev","operator":"eq","value":true}],"rule_id":"` + id.String() + `"` + extra + `}`
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/priority-rules/dry-run", strings.NewReader(body))
		w := httptest.NewRecorder()
		h.DryRun(w, req.WithContext(context.WithValue(req.Context(), middleware.TenantIDKey, as.String())))
		return w
	}
	if w := call(other, ""); w.Code != http.StatusNotFound || run.got != nil {
		t.Fatalf("another organization: %d %s", w.Code, w.Body)
	}
	w := call(tenant, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"released":2`) {
		t.Fatalf("own rule: %d %s", w.Code, w.Body)
	}
	if run.got.ID() != id || run.got.EvaluationOrder() != 40 || run.got.PriorityClass() != vulnerability.PriorityP1 {
		t.Errorf("draft %s order %d class %s", run.got.ID(), run.got.EvaluationOrder(), run.got.PriorityClass())
	}
	if call(tenant, `,"evaluation_order":70`); run.got.EvaluationOrder() != 70 {
		t.Errorf("order %d, want the edited 70", run.got.EvaluationOrder())
	}
}
