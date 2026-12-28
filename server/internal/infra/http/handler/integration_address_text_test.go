package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// A refused address is said in words, without the request's field name.
func TestIntegration_RefusedAddressText(t *testing.T) {
	h := NewIntegrationHandler(nil, validator.New(), logger.NewNop())
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/integrations/test-credentials",
		strings.NewReader(`{"category":"scm","provider":"github","auth_type":"token","base_url":"http://localhost/x","credentials":"t"}`))
	w := httptest.NewRecorder()
	h.TestCredentials(w, r)
	body := w.Body.String()
	if w.Code != http.StatusBadRequest || strings.Contains(body, "base_url") ||
		!strings.Contains(body, "This address cannot be used: localhost URLs are not allowed") {
		t.Fatalf("%d %s", w.Code, body)
	}
}
