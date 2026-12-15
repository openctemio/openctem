package apierror

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func TestFromServiceError_MapsEverySharedSentinel(t *testing.T) {
	uuid := "3f2b8c1e-4d5a-4b6c-9e7f-0a1b2c3d4e5f"
	cases := []struct {
		name     string
		err      error
		resource string
		status   int
		code     Code
		message  string // exact public message; "" skips the check
	}{
		{"not found names the resource, never the service text",
			fmt.Errorf("load: %w", fmt.Errorf("%w: tool %s not found", shared.ErrNotFound, uuid)), "Tool",
			http.StatusNotFound, CodeNotFound, "Tool not found"},
		{"not found without a resource", shared.ErrNotFound, "",
			http.StatusNotFound, CodeNotFound, "Resource not found"},
		{"duplicate keeps the service sentence, not the outer context",
			fmt.Errorf("create group: %w", fmt.Errorf("%w: slug 'red' is already taken", shared.ErrAlreadyExists)), "Group",
			http.StatusConflict, CodeConflict, "slug 'red' is already taken"},
		{"duplicate without a sentence names the resource", shared.ErrAlreadyExists, "Tool",
			http.StatusConflict, CodeConflict, "Tool already exists"},
		{"conflict (a platform tool's name) is 409, not 500",
			fmt.Errorf("%w: \"nuclei\" is the name of a platform tool; choose another name", shared.ErrConflict), "Tool",
			http.StatusConflict, CodeConflict, "\"nuclei\" is the name of a platform tool; choose another name"},
		{"validation", fmt.Errorf("update: %w", fmt.Errorf("%w: name is required", shared.ErrValidation)), "",
			http.StatusBadRequest, CodeBadRequest, "name is required"},
		{"invalid input", fmt.Errorf("%w: page size too large", shared.ErrInvalidInput), "",
			http.StatusBadRequest, CodeBadRequest, "page size too large"},
		{"forbidden takes the domain message",
			shared.NewDomainError("FORBIDDEN", "platform builtin tools cannot be deleted", shared.ErrForbidden), "Tool",
			http.StatusForbidden, CodeForbidden, "platform builtin tools cannot be deleted"},
		{"forbidden without text", shared.ErrForbidden, "",
			http.StatusForbidden, CodeForbidden, "Access denied"},
		{"unauthorized", shared.ErrUnauthorized, "",
			http.StatusUnauthorized, CodeUnauthorized, "Authentication required"},
		{"query timeout", fmt.Errorf("list: %w", shared.ErrQueryTimeout), "",
			http.StatusServiceUnavailable, CodeQueryTimeout, ""},
		{"unknown error is a generic 500",
			errors.New(`pq: duplicate key value violates unique constraint "tools_name_key"`), "Tool",
			http.StatusInternalServerError, CodeInternalError, ""},
		{"nil is a 500, never a panic", nil, "",
			http.StatusInternalServerError, CodeInternalError, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := FromServiceError(tc.err, tc.resource)
			if got.Status != tc.status || got.Code != tc.code {
				t.Fatalf("got %d %s, want %d %s", got.Status, got.Code, tc.status, tc.code)
			}
			msg := got.ToResponse().Message
			if tc.message != "" && msg != tc.message {
				t.Errorf("message %q, want %q", msg, tc.message)
			}
			if strings.Contains(msg, uuid) || strings.Contains(msg, "pq:") || strings.Contains(msg, "create group") {
				t.Errorf("message carries server-only text: %q", msg)
			}
			if tc.err != nil && !errors.Is(got, tc.err) {
				t.Errorf("the original error is not kept for the log")
			}
		})
	}
}

func TestFromServiceError_PassesAPIErrorAndDetails(t *testing.T) {
	coded := FromCode(CodeScanWorkflowInUse)
	if got := FromServiceError(fmt.Errorf("delete: %w", coded), "Scan workflow"); got != coded {
		t.Fatalf("an *apierror.Error is written as it is, got %+v", got)
	}

	details := map[string]any{"refused": []string{"192.0.2.1"}}
	de := shared.NewDomainError("TARGETS_REFUSED", "some targets are outside the scope", shared.ErrValidation).WithDetails(details)
	got := FromServiceError(fmt.Errorf("trigger: %w", de), "")
	if got.Status != http.StatusBadRequest || got.Message != "some targets are outside the scope" {
		t.Fatalf("got %d %q", got.Status, got.Message)
	}
	if got.Details == nil {
		t.Fatal("domain error details are dropped")
	}
}

// A 4xx sentence that still holds technical text is cleaned by SafeMessage.
func TestFromServiceError_CleansTechnicalText(t *testing.T) {
	err := fmt.Errorf("%w: dial tcp 10.0.0.5:5432: connection refused", shared.ErrValidation)
	msg := FromServiceError(err, "").ToResponse().Message
	if strings.Contains(msg, "dial tcp") {
		t.Fatalf("technical text reached the message: %q", msg)
	}
}

func TestWriteServiceError_WritesJSONWithRequestID(t *testing.T) {
	for _, log := range []*logger.Logger{nil, logger.NewNop()} {
		rec := httptest.NewRecorder()
		rec.Header().Set(requestIDHeader, "req-1")
		WriteServiceError(rec, log, errors.New("sql: connection is already closed"), "Tool")
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status %d", rec.Code)
		}
		var body Response
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("body is not the JSON error shape: %v (%s)", err, rec.Body.String())
		}
		if body.Code != CodeInternalError || body.RequestID != "req-1" || strings.Contains(body.Message, "sql") {
			t.Fatalf("body %+v", body)
		}
	}

	rec := httptest.NewRecorder()
	WriteServiceError(rec, logger.NewNop(), fmt.Errorf("%w: tool exists", shared.ErrConflict), "Tool")
	if rec.Code != http.StatusConflict {
		t.Fatalf("conflict status %d", rec.Code)
	}
}
