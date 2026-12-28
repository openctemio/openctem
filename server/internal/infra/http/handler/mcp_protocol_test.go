package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/remediation"
)

func TestNegotiateProtocol(t *testing.T) {
	for params, want := range map[string]string{
		``:                                 "2024-11-05",
		`{}`:                               "2024-11-05",
		`[]`:                               "2024-11-05",
		`{"protocolVersion":7}`:            "2024-11-05",
		`{"protocolVersion":"2024-11-05"}`: "2024-11-05",
		`{"protocolVersion":"2025-03-26"}`: "2024-11-05",
		`{"protocolVersion":"2025-06-18"}`: "2025-06-18",
		`{"protocolVersion":"2025-11-25"}`: "2025-11-25",
		`{"protocolVersion":"2031-01-01"}`: "2025-11-25",
	} {
		if got := negotiateProtocol([]byte(params)); got != want {
			t.Errorf("%s: %s, want %s", params, got, want)
		}
	}
	// Through the endpoint.
	_, resp := doRPC(t, newTestMCP(&fakeFindingReader{}), "tenant-a",
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{}}}`)
	if !strings.Contains(string(resp.Result), `"protocolVersion":"2025-11-25"`) {
		t.Errorf("initialize: %s", resp.Result)
	}
}

func TestProtocolHeader(t *testing.T) {
	for header, want := range map[string]bool{"": true, "2024-11-05": true, "2025-03-26": true, "2025-06-18": true, "2025-11-25": true,
		"2031-01-01": false, "x\r\ny": false} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/mcp", nil)
		if header != "" {
			r.Header[http.CanonicalHeaderKey(mcpProtocolHeader)] = []string{header}
		}
		if got := knownProtocolHeader(r); got != want {
			t.Errorf("%q: %v, want %v", header, got, want)
		}
	}
}

func TestListTasksArguments(t *testing.T) {
	in, err := listTasksArgs{}.input()
	if err != nil || !in.Mine || len(in.Filter.States) != len(remediation.OpenTaskStates()) {
		t.Errorf("defaults: %+v %v", in, err)
	}
	in, err = listTasksArgs{Assignee: "all", State: "done, canceled", Overdue: true}.input()
	if err != nil || in.Mine || len(in.Filter.States) != 2 || !in.Filter.Overdue {
		t.Errorf("all, done: %+v %v", in, err)
	}
	if in, err = (listTasksArgs{State: "all"}).input(); err != nil || len(in.Filter.States) != 0 {
		t.Errorf("state=all: %+v %v", in, err)
	}
	for _, bad := range []listTasksArgs{{Assignee: "jane"}, {State: "finished"}, {Search: strings.Repeat("x", 201)}} {
		if _, err := bad.input(); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
