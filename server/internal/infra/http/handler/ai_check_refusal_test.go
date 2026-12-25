package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
)

// Only a start with other AI settings has this code: the page then shows the new
// estimate. The other refusals can leave the check in the same state.
func TestAICheck_ChangedSettingsHaveTheirOwnCode(t *testing.T) {
	for err, own := range map[error]bool{
		aicheck.ErrPreparedAnew: true,
		aicheck.ErrNoLimit:      false,
		aicheck.ErrNotNow:       false,
		aicheck.ErrTrialOpen:    false,
	} {
		w := httptest.NewRecorder()
		(&AICheckHandler{}).fail(w, fmt.Errorf("start: %w", err))
		var e struct {
			Code string `json:"code"`
		}
		if jerr := json.Unmarshal(w.Body.Bytes(), &e); jerr != nil {
			t.Fatal(jerr)
		}
		if w.Code != http.StatusConflict || (e.Code == "AI_CHECK_SETTINGS_CHANGED") != own {
			t.Errorf("%v = %d %s", err, w.Code, e.Code)
		}
	}
}
