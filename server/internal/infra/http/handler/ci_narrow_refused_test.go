package handler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// An API key that may not take a trust's repositories out of scope is told
// who can do it, and where.
func TestCINarrowRefused_SaysWhatWorks(t *testing.T) {
	w := httptest.NewRecorder()
	h := &CIAdminHandler{logger: logger.NewNop()}
	h.writeErr(w, fmt.Errorf("update: %w", scopeapp.ErrEntryNeedsFullAccess), "update", "CI trust configuration")
	body := w.Body.String()
	if w.Code != http.StatusForbidden || !strings.Contains(body, "SCOPE_ENTRY_NEEDS_FULL_ACCESS") ||
		!strings.Contains(body, "an administrator changes, disables or deletes the configuration in the console") {
		t.Fatalf("%d %s", w.Code, body)
	}
}
