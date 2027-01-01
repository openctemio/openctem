package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The bucket setup texts take no key: a field that would carry one is
// refused, not ignored.
func TestEdgeLinkBucketSetup_TakesNoKey(t *testing.T) {
	h := NewEdgeLinkHandler(nil, logger.NewNop())
	call := func(body string) *httptest.ResponseRecorder {
		ctx := context.WithValue(t.Context(), middleware.TenantIDKey, shared.NewID().String())
		w := httptest.NewRecorder()
		h.BucketSetup(w, httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/integrations/edge-links/bucket-setup", strings.NewReader(body)))
		return w
	}
	if w := call(`{"bucket":"drop-1","region":"eu-west-1"}`); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "create_script") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for _, field := range []string{"access_key", "secret_key", "access_key_id", "secret_access_key", "token"} {
		w := call(`{"bucket":"drop-1","region":"eu-west-1","` + field + `":"EXAMPLEVALUE"}`)
		if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "EXAMPLEVALUE") {
			t.Errorf("%s: %d %s", field, w.Code, w.Body)
		}
	}
}
