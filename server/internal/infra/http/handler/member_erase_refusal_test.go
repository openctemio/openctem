package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A refused erase has its own code, so the console says what to do, and one
// sentence for every reason: it never tells which organization, or whether
// it was a membership, an invitation or a request.
func TestEraseRefusal_HasOneCodeAndNamesNoReason(t *testing.T) {
	h := &TenantHandler{logger: logger.NewNop()}
	rec := httptest.NewRecorder()
	h.writeLifecycleError(rec, tenantdom.ErrEraseNotAllowed)
	var body struct{ Code, Message string }
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusConflict || body.Code != "MEMBER_ERASE_NOT_ALLOWED" {
		t.Fatalf("answer = %d %q, want 409 MEMBER_ERASE_NOT_ALLOWED", rec.Code, body.Code)
	}
	if !strings.Contains(body.Message, "delete the account themselves") || strings.HasPrefix(body.Message, "conflict") {
		t.Errorf("message = %q", body.Message)
	}
}
