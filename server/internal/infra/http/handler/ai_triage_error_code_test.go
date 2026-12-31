package handler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aitriage"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Somebody on the finding already: the answer names the real cause.
func TestAIAnalysis_WhoIsOnTheFinding(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code string
	}{
		{fmt.Errorf("start: %w", aidom.ErrRunInFlight), "AI_RUN_IN_FLIGHT"},
		{fmt.Errorf("start: %w", aidom.ErrAIAgentOnIt), "AI_AGENT_ON_IT"},
	} {
		rec := httptest.NewRecorder()
		if !writeAnalysisTaken(rec, tc.err) {
			t.Errorf("%v: no answer", tc.err)
			continue
		}
		if code, msg := errorBody(t, rec); rec.Code != http.StatusConflict || code != tc.code || msg == "" {
			t.Errorf("%v: %d %q %q", tc.err, rec.Code, code, msg)
		}
	}
	rec := httptest.NewRecorder()
	if writeAnalysisTaken(rec, nil) || writeAnalysisTaken(rec, shared.ErrNotFound) || rec.Body.Len() != 0 {
		t.Error("answered about something else")
	}
}

// "AI is not available here" is never answered as "you have no permission":
// each reason has its own code, so the web UI can show the reason and where
// to fix it. Internal error text is never in the body.
func TestAITriageHandler_ErrorCodes(t *testing.T) {
	h := &AITriageHandler{logger: logger.NewNop()}
	cases := []struct {
		err    error
		status int
		code   string
	}{
		{aitriage.ErrPlatformAINotSetUp, http.StatusServiceUnavailable, "AI_PLATFORM_NOT_CONFIGURED"},
		{aitriage.ErrAIDisabled, http.StatusForbidden, "AI_DISABLED"},
		{aitriage.ErrOwnProviderNotAllowed, http.StatusForbidden, "AI_OWN_PROVIDER_NOT_ALLOWED"},
		{fmt.Errorf("%w: campaign_tlp_above_limit", aitriage.ErrPolicyRestricted), http.StatusForbidden, "AI_POLICY_RESTRICTED"},
		{fmt.Errorf("failed to get finding: %w", shared.ErrNotFound), http.StatusNotFound, "NOT_FOUND"},
		{fmt.Errorf("%w: data scope", shared.ErrForbidden), http.StatusForbidden, "FORBIDDEN"},
		{fmt.Errorf("pq: connection to 10.0.0.5 refused"), http.StatusInternalServerError, "INTERNAL_ERROR"},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		h.handleServiceError(rec, tc.err)
		code, msg := errorBody(t, rec)
		if rec.Code != tc.status || code != tc.code || msg == "" {
			t.Errorf("%v: status=%d code=%q message=%q, want %d %s", tc.err, rec.Code, code, msg, tc.status, tc.code)
		}
		if strings.Contains(rec.Body.String(), "10.0.0.5") || strings.Contains(rec.Body.String(), "campaign_tlp") {
			t.Errorf("%v: internal detail leaked: %s", tc.err, rec.Body.String())
		}
	}
}

// What the queue refuses says which limit, with its numbers.
func TestAITriageHandler_QueueErrors(t *testing.T) {
	h := NewAITriageHandler(nil, logger.NewNop())
	for _, tc := range []struct {
		err    error
		status int
		code   string
		in     string
	}{
		{&aitriagedom.QueueFullError{Person: true, Waiting: 60, Limit: 100}, http.StatusTooManyRequests, "AI_QUEUE_FULL_PERSON", `"waiting":60,"limit":100`},
		{fmt.Errorf("ask: %w", &aitriagedom.QueueFullError{Waiting: 1000, Limit: 1000}), http.StatusTooManyRequests, "AI_QUEUE_FULL_ORG", `"waiting":1000,"limit":1000`},
		{aitriagedom.ErrRunStarted, http.StatusConflict, "AI_RUN_STARTED", "started"},
	} {
		rec := httptest.NewRecorder()
		h.handleServiceError(rec, tc.err)
		code, _ := errorBody(t, rec)
		if rec.Code != tc.status || code != tc.code || !strings.Contains(rec.Body.String(), tc.in) {
			t.Errorf("%v: %d %s", tc.err, rec.Code, rec.Body.String())
		}
	}
}
