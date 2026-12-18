package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// Where a decision takes a recent re-verification instead of an
// authenticator code (research note 549 OD-11), the refusal is the console's
// 403 STEP_UP_REQUIRED, so its re-verification dialog opens and the request
// is sent again; never a 500 or a generic 403.
func TestSelfApprovalPathsAnswerStepUpRequired(t *testing.T) {
	refusal := &middleware.StepUpRequiredError{Tier: stepup.TierCritical, Rule: stepup.LegacyPolicy().Rule(stepup.TierCritical)}
	paths := map[string]func(w http.ResponseWriter){
		"finding self-approval": func(w http.ResponseWriter) {
			NewVulnerabilityHandler(nil, validator.New(), logger.NewNop()).handleServiceError(w, refusal, "approval")
		},
		"exposure disposition": func(w http.ResponseWriter) {
			(&ExposureHandler{}).handleServiceError(w, refusal)
		},
		"scan window override": func(w http.ResponseWriter) {
			(&ScanWindowHandler{logger: logger.NewNop()}).handleError(w, refusal)
		},
		"sign-in method change": func(w http.ResponseWriter) {
			if !writeAuthTableError(w, refusal) {
				t.Error("the auth error table did not answer a re-verification refusal")
			}
		},
	}
	for name, run := range paths {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			run(rec)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
			}
			var body struct {
				Code string `json:"code"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &body)
			if body.Code != string(middleware.CodeStepUpRequired) {
				t.Fatalf("code %q", body.Code)
			}
		})
	}
}

// A self-approval body without an authenticator code is valid (the session's
// re-verification proves it); a malformed code still is not.
func TestSelfApproveBodiesTakeNoCode(t *testing.T) {
	v := validator.New()
	if err := v.Validate(SelfApproveRequest{Reason: "sole owner"}); err != nil {
		t.Fatalf("finding self-approval without a code: %v", err)
	}
	if err := v.Validate(SelfApproveRequest{Reason: "sole owner", Code: "12"}); err == nil {
		t.Fatal("a malformed code was accepted")
	}
	if err := v.Validate(SelfApproveScopeTargetRequest{Reason: "sole owner"}); err != nil {
		t.Fatalf("scope self-approval without a code: %v", err)
	}
}
