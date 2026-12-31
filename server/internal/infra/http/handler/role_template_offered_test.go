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

// A template that is no longer offered is refused with its own code and the
// name of what replaced it, the same for a role and for a team.
func TestTemplateNotOffered_NamesTheReplacement(t *testing.T) {
	err := fmt.Errorf("set access: %w", &accesscontrol.TemplateNotOfferedError{Template: "Bug-bounty triager", Replacement: "Security analyst"})
	for name, write := range map[string]func(http.ResponseWriter, error){
		"team": (&GroupHandler{logger: logger.NewNop()}).handleServiceError,
		"role": (&RoleHandler{logger: logger.NewNop()}).handleServiceError,
	} {
		rec := httptest.NewRecorder()
		write(rec, err)
		var body struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusBadRequest || body.Code != "ROLE_TEMPLATE_NOT_OFFERED" ||
			body.Message != "Bug-bounty triager is no longer offered for a new role or team. Use Security analyst instead." {
			t.Errorf("%s: %d %+v", name, rec.Code, body)
		}
	}
}

// The catalog says of every template whether it is offered and what replaces it.
func TestListRoleTemplates_SaysWhatIsOffered(t *testing.T) {
	rec := httptest.NewRecorder()
	(&RoleHandler{logger: logger.NewNop()}).ListRoleTemplates(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/roles/templates", nil))
	var body RoleTemplateListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	offered := 0
	for _, tpl := range body.Templates {
		if tpl.Group == "" || tpl.Offered != (tpl.ReplacedBy == "") {
			t.Errorf("%s: offered %v, group %q, replaced by %q", tpl.ID, tpl.Offered, tpl.Group, tpl.ReplacedBy)
		}
		if tpl.Offered {
			offered++
		}
	}
	if len(body.Templates) != 19 || offered != 11 {
		t.Errorf("%d templates, %d offered; want 19 and 11", len(body.Templates), offered)
	}
}
