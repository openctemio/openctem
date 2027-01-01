package routes

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// pollService knows the run tokens that end in "good".
type pollService struct {
	handler.CIRunService
	run     *cirun.Run
	lookups atomic.Int32
}

func (s *pollService) Authenticate(_ context.Context, token string) (*cirun.Run, error) {
	s.lookups.Add(1)
	if !strings.HasSuffix(token, "good") {
		return nil, shared.ErrNotFound
	}
	return s.run, nil
}

func (s *pollService) UploadStatus(context.Context, *cirun.Run, shared.ID, time.Duration) (*cirunapp.UploadReceipt, error) {
	return &cirunapp.UploadReceipt{UploadID: shared.NewID()}, nil
}

// Many runs behind one address, each with a valid run token, are not limited
// by their address; wrong tokens from it still are, before the database.
func TestCIRun_PollsOfManyRunsBehindOneAddress(t *testing.T) {
	svc := &pollService{run: &cirun.Run{ID: shared.NewID(), TenantID: shared.NewID()}}
	router := infrahttp.NewChiRouter()
	registerCIRoutes(router, nil, handler.NewCIRunnerHandler(svc, logger.NewNop()), chain(), nil, chain(), nil, logger.NewNop())
	poll := func(token string) int {
		// Each poll of a different run would have its own run budget.
		svc.run = &cirun.Run{ID: shared.NewID(), TenantID: svc.run.TenantID}
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/ci/runs/"+svc.run.ID.String()+"/results/"+shared.NewID().String(), nil)
		r.RemoteAddr = "198.51.100.40:40000"
		r.Header.Set("Authorization", "Bearer "+cirun.TokenPrefix+token)
		w := httptest.NewRecorder()
		router.(interface{ Handler() http.Handler }).Handler().ServeHTTP(w, r)
		return w.Code
	}
	for i := range 300 {
		if code := poll(strings.Repeat("a", 40) + "good"); code != http.StatusOK {
			t.Fatalf("poll %d: got %d, want 200", i+1, code)
		}
	}
	svc.lookups.Store(0)
	limited := false
	for range 300 {
		if poll(strings.Repeat("a", 40)+"bad") == http.StatusTooManyRequests {
			limited = true
		}
	}
	if !limited || svc.lookups.Load() > 150 {
		t.Fatalf("wrong tokens: limited %v after %d lookups", limited, svc.lookups.Load())
	}
}
