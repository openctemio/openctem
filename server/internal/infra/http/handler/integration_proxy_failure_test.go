package handler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A list of repositories the outbound proxy stopped answers with the network
// message, not a 500.
func TestIntegrationProxyRefusalAnswer(t *testing.T) {
	h := &IntegrationHandler{logger: logger.NewNop()}
	w := httptest.NewRecorder()
	h.handleServiceError(w, fmt.Errorf("list repositories: %w", &httpsec.ProxyRefusedError{Status: 403}))

	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "INTEGRATION_NETWORK_REFUSED") {
		t.Fatalf("answered %d %s", w.Code, w.Body.String())
	}
}
