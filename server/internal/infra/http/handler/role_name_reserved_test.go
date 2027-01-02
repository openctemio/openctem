package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The refusal has its own code and says which name is taken, so the page can
// say it in the reader's language.
func TestRoleNameReserved_NamesTheRole(t *testing.T) {
	rec := httptest.NewRecorder()
	(&RoleHandler{logger: logger.NewNop()}).handleServiceError(rec,
		fmt.Errorf("create: %w", &accesscontrol.RoleNameReservedError{Name: "Viewer"}))
	var body struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Details struct {
			Params map[string]string `json:"params"`
		} `json:"details"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusBadRequest || body.Code != "ROLE_NAME_RESERVED" || body.Details.Params["name"] != "Viewer" ||
		body.Message != "Viewer is the name of a built-in role. Choose another name." {
		t.Errorf("%d %+v", rec.Code, body)
	}
}
