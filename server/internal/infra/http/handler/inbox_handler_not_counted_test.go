package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/finding"
	inboxapp "github.com/openctemio/openctem/server/internal/app/inbox"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type slowFindingCounter struct{}

func (slowFindingCounter) IncludeInformational(context.Context, string, *bool) bool { return false }

func (slowFindingCounter) CountQuickViewsOf(context.Context, finding.FilterCaller, bool, []string) ([]finding.QuickViewCount, error) {
	return nil, vulnerability.ErrFindingCountTimeout
}

func (slowFindingCounter) CountApprovalQueues(context.Context, finding.ApprovalQueueInput) (map[vulnerability.ApprovalQueue]int64, error) {
	return map[vulnerability.ApprovalQueue]int64{vulnerability.ApprovalQueueRequested: 2}, nil
}

func (slowFindingCounter) CountClosureProposals(context.Context, string) (int, error) { return 0, nil }

// An unknown figure is left out of the answer: a client must not be able to
// read it as 0.
func TestInboxSummary_UncountedFiguresAreAbsentFromTheAnswer(t *testing.T) {
	h := NewInboxHandler(inboxapp.NewService(slowFindingCounter{}, nil, nil), logger.NewNop())
	ctx := context.WithValue(context.Background(), middleware.TenantIDKey, "11111111-1111-7111-8111-111111111111")
	ctx = context.WithValue(ctx, middleware.UserIDKey, "22222222-2222-7222-8222-222222222222")
	ctx = context.WithValue(ctx, middleware.FetchedPermissionsKey, []string{permission.FindingsRead.String()})
	rec := httptest.NewRecorder()
	h.Summary(rec, httptest.NewRequest(http.MethodGet, "/api/v1/me/inbox/summary", nil).WithContext(ctx))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	var got struct {
		Queues     map[string]any `json:"queues"`
		Total      *int64         `json:"total"`
		NotCounted []string       `json:"not_counted"`
	}
	var raw map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw["total"]; ok {
		t.Errorf("total = %v, want the key absent", raw["total"])
	}
	for _, k := range []string{"assigned", "team", "due_soon", "expiring"} {
		if v, ok := got.Queues[k]; ok {
			t.Errorf("%s = %v, want the key absent", k, v)
		}
	}
	if got.Queues["requested"] != float64(2) || len(got.NotCounted) != 4 {
		t.Errorf("queues %v, not counted %v", got.Queues, got.NotCounted)
	}
}
