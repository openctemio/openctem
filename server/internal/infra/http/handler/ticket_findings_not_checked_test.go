package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/ticketing"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The findings of a task changed while its ticket text was made: the person
// is told to try again, in plain words, never the internal error.
func TestTicketErrors_FindingsNotCheckedAsksToTryAgain(t *testing.T) {
	err := fmt.Errorf("render mapping profile: %w", ticketing.ErrFindingsNotChecked)
	for name, write := range map[string]func(http.ResponseWriter, error){
		"task issue":      (&JiraWebhookHandler{logger: logger.NewNop()}).taskIssueError,
		"mapping preview": (&TicketMappingHandler{logger: logger.NewNop()}).fail,
	} {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			write(rec, err)
			var b errBody
			if e := json.Unmarshal(rec.Body.Bytes(), &b); e != nil {
				t.Fatal(e)
			}
			if rec.Code != http.StatusConflict || b.Code != "TICKET_FINDINGS_CHANGED" ||
				b.Message != "The findings of this task just changed. Try again in a minute." {
				t.Errorf("%d %+v", rec.Code, b)
			}
		})
	}
}
