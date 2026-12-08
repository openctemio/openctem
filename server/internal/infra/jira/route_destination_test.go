package jira

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	appjira "github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// fakeJiraWithProjects adds project search (SEC only) to fakeJira.
func fakeJiraWithProjects(t *testing.T) *httptest.Server {
	t.Helper()
	meta := fakeJira(t)
	t.Cleanup(meta.Close)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rest/api/2/project/search" {
			_, _ = io.WriteString(w, `{"isLast":true,"values":[{"id":"1","key":"SEC","name":"Security"}]}`)
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, meta.URL+r.URL.RequestURI(), nil)
		if err != nil {
			http.Error(w, "upstream", http.StatusBadGateway)
			return
		}
		resp, err := meta.Client().Do(req)
		if err != nil {
			http.Error(w, "upstream", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
}

func TestCheckRouteDestination(t *testing.T) {
	srv := fakeJiraWithProjects(t)
	defer srv.Close()
	intg := ticketingIntegration(t, map[string]any{"project_key": "SEC"})
	ctx := context.Background()

	cases := []struct {
		name    string
		project string
		typ     appjira.IssueTypeRef
		covered map[string]bool
		ok      bool
	}{
		{"unknown project", "NOPE", appjira.IssueTypeRef{Name: "Remediation Task"}, nil, false},
		{"type by name", "SEC", appjira.IssueTypeRef{Name: "remediation task"}, nil, true},
		{"type by id", "SEC", appjira.IssueTypeRef{ID: "10043", Name: "Renamed"}, nil, true},
		{"unknown id", "SEC", appjira.IssueTypeRef{ID: "99999", Name: "Remediation Task"}, nil, false},
		{"unknown name", "SEC", appjira.IssueTypeRef{Name: "Story"}, nil, false},
		{"sub-task type", "SEC", appjira.IssueTypeRef{Name: "Sub-task"}, nil, false},
		{"required field not filled", "SEC", appjira.IssueTypeRef{Name: "Security Finding"}, nil, false},
		{"required field filled by a profile", "SEC", appjira.IssueTypeRef{Name: "Security Finding"},
			map[string]bool{"finding/SEC/10042": true}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkerFor(t, srv, tc.covered).CheckRouteDestination(ctx, intg, tc.project, tc.typ)
			if tc.ok && err != nil {
				t.Fatalf("err = %v, want ok", err)
			}
			if !tc.ok && !errors.Is(err, shared.ErrValidation) {
				t.Fatalf("err = %v, want a validation refusal", err)
			}
		})
	}

	// Jira not answering refuses the save (the destination cannot be verified).
	srv.Close()
	if err := checkerFor(t, srv, nil).CheckRouteDestination(ctx, intg, "SEC", appjira.IssueTypeRef{Name: "Bug"}); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("unreachable Jira: err = %v", err)
	}
}
