package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/runlog"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type busyRunLog struct{ runLogReader }

func (busyRunLog) Lookup(context.Context, shared.ID, runlog.LookupInput) (runlog.LookupResult, error) {
	return runlog.LookupResult{}, fmt.Errorf("lookup: %w", runlog.ErrLookupBusy)
}

// A lookup that finds every place taken is told when to ask again.
func TestLookupRunLog_Busy(t *testing.T) {
	h := &ScanWorkflowHandler{logger: logger.NewNop()}
	h.SetRunLog(busyRunLog{})
	ctx := context.WithValue(t.Context(), middleware.TenantIDKey, shared.NewID().String())
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/scan-runs/lookup?q=app.example.com", nil)
	w := httptest.NewRecorder()
	h.LookupRunLog(w, r)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "5" {
		t.Errorf("%d, Retry-After %q: %s", w.Code, w.Header().Get("Retry-After"), w.Body)
	}
	var body struct {
		Details struct {
			Reason string `json:"reason"`
			Wait   int    `json:"retry_after_seconds"`
		} `json:"details"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Details.Reason != "lookups_running" || body.Details.Wait != 5 {
		t.Errorf("details %+v, %v", body.Details, err)
	}
}
