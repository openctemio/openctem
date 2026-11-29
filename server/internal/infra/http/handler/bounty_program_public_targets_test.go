package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	bp "github.com/openctemio/openctem/server/pkg/domain/bountyprogram"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A program entry that is not a public internet target answers 400 with
// its code and a plain message naming the item.
func TestProgramNotPublicAnswers400(t *testing.T) {
	h := NewBountyProgramHandler(nil, nil, logger.NewNop())
	w := httptest.NewRecorder()
	h.writeError(w, bp.NotPublicError([]string{"10.0.0.0/8"}))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", w.Code)
	}
	var body struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Code != bp.CodeTargetNotPublic || !strings.Contains(body.Message, "10.0.0.0/8") ||
		!strings.Contains(body.Message, "public internet") {
		t.Fatalf("body = %s", w.Body.String())
	}
}
