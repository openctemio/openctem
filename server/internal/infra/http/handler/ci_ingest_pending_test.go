package handler

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Runs told to ask again are not all told the same second.
func TestIngestPendingRetryAfterIsSpread(t *testing.T) {
	h := NewCIRunnerHandler(nil, logger.NewNop())
	seen := map[int]bool{}
	for range 200 {
		w := httptest.NewRecorder()
		h.writeErr(w, "evaluate", cirunapp.ErrUploadsPending)
		n, err := strconv.Atoi(w.Header().Get("Retry-After"))
		if w.Code != http.StatusServiceUnavailable || err != nil || n < 3 || n > 7 {
			t.Fatalf("got %d, Retry-After %q", w.Code, w.Header().Get("Retry-After"))
		}
		seen[n] = true
	}
	if len(seen) < 3 {
		t.Fatalf("waits are not spread: %v", seen)
	}
}
