package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/adminnotice"
	"github.com/openctemio/openctem/server/internal/app/platformalert"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type stubDestination struct {
	set bool
	err error
}

func (s *stubDestination) ID() string { return platformalert.DestinationWebhook }

func (s *stubDestination) Status(context.Context) (platformalert.ChannelStatus, error) {
	if !s.set {
		return platformalert.ChannelStatus{}, nil
	}
	return platformalert.ChannelStatus{On: true, Address: "v1", Host: "hooks.example.com"}, nil
}

func (s *stubDestination) Send(context.Context, string, string) error { return s.err }

func TestAlertDestinationsHandler(t *testing.T) {
	dest := &stubDestination{set: true}
	h := NewAdminPlatformSettingsHandler(nil, logger.NewNop())
	h.AlertDestinations = platformalert.NewDestinations(&settingMemRepo{rows: map[string]platformsetting.State{}}, nil, logger.NewNop(), dest)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /d", h.ListAlertDestinations)
	mux.HandleFunc("POST /d/{id}/test", h.TestAlertDestination)
	mux.HandleFunc("POST /d/{id}/seen", h.AnswerAlertDestination)
	mux.HandleFunc("POST /old", h.TestAlertWebhook)
	call := func(method, path string, body any, want int) string {
		t.Helper()
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, emailRequest(t, method, path, body))
		if rec.Code != want {
			t.Fatalf("%s %s = %d, want %d: %s", method, path, rec.Code, want, rec.Body)
		}
		return rec.Body.String()
	}
	one := func(body string) (d AlertDestinationResponse) {
		t.Helper()
		if err := json.Unmarshal([]byte(body), &d); err != nil {
			t.Fatal(err)
		}
		return d
	}

	call("POST", "/d/pager/test", nil, http.StatusNotFound)
	call("POST", "/d/webhook/seen", map[string]any{"seen": true, "tested_at": "2026-05-04T09:00:00Z"}, http.StatusConflict)

	d := one(call("POST", "/d/webhook/test", nil, http.StatusOK))
	if !d.AskSeen || d.LastTest == nil || d.LastTest.Code != adminnotice.CodeAccepted || d.State != platformalert.StateUnconfirmed {
		t.Fatalf("tested = %+v", d)
	}
	for _, bad := range []any{map[string]any{"seen": true}, map[string]any{"tested_at": d.LastTest.At}, map[string]any{"seen": "yes", "tested_at": d.LastTest.At}, "{"} {
		call("POST", "/d/webhook/seen", bad, http.StatusBadRequest)
	}
	if d = one(call("POST", "/d/webhook/seen", map[string]any{"seen": false, "tested_at": d.LastTest.At}, http.StatusOK)); d.State != platformalert.StateBroken || d.BrokenSince == "" {
		t.Fatalf("not seen = %+v", d)
	}
	var l AlertDestinationsResponse
	if err := json.Unmarshal([]byte(call("GET", "/d", nil, http.StatusOK)), &l); err != nil || l.Reached || len(l.Destinations) != 1 || l.Destinations[0].Host != "hooks.example.com" {
		t.Fatalf("list = %+v, %v", l, err)
	}

	// A refused test is a result here, and the older route's 502.
	dest.err = &adminnotice.DeliveryError{Code: adminnotice.CodeRejected, Status: 404}
	if d = one(call("POST", "/d/webhook/test", nil, http.StatusOK)); d.LastTest.Code != adminnotice.CodeRejected || d.LastTest.Status != 404 || d.AskSeen {
		t.Fatalf("refused = %+v", d)
	}
	if body := call("POST", "/old", nil, http.StatusBadGateway); !strings.Contains(body, adminnotice.CodeRejected) {
		t.Fatalf("body = %s", body)
	}
	dest.err = nil
	call("POST", "/old", nil, http.StatusNoContent)

	dest.set = false
	call("POST", "/d/webhook/test", nil, http.StatusConflict)
	call("POST", "/old", nil, http.StatusConflict)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/d/webhook/test", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("without an administrator: %d", rec.Code)
	}
}
