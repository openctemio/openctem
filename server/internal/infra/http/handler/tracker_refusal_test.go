package handler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A tracker that refuses a request made for a person is a 502 with a plain
// sentence: not a 500 "internal server error", and not a 400 that reads as
// the person's mistake.
func TestTrackerRefusal_IsABadGatewayWithItsSentence(t *testing.T) {
	cause := fmt.Errorf("create jira ticket: %w", &httpsec.UpstreamStatusError{Provider: "jira", Status: http.StatusServiceUnavailable})
	refusal := jira.NewTrackerRefusal(cause)
	if refusal == nil {
		t.Fatal("a tracker answer must be worded")
	}
	for name, write := range map[string]func(w http.ResponseWriter, err error){
		"create ticket": func(w http.ResponseWriter, err error) {
			(&JiraWebhookHandler{logger: logger.NewNop()}).handleError(w, err)
		},
		"campaign picker": func(w http.ResponseWriter, err error) {
			(&PentestHandler{logger: logger.NewNop()}).handleError(w, err)
		},
	} {
		rec := httptest.NewRecorder()
		write(rec, refusal)
		if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "Try again") {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "503") || strings.Contains(rec.Body.String(), "internal server error") {
			t.Fatalf("%s: %s", name, rec.Body.String())
		}
	}
}
