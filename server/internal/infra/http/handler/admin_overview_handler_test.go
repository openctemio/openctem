package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Only platform sensors are counted, and stale or erroring ones count as
// offline: the overview is about the shared fleet the operator runs.
func TestBuildAdminOverviewPlatformSensors(t *testing.T) {
	ops := postgres.OpsSnapshot{Sensors: []postgres.OpsSensorCount{
		{Platform: true, Health: "online", Count: 3},
		{Platform: true, Health: "offline", Count: 1},
		{Platform: true, Health: "stale", Count: 1},
		{Platform: true, Health: "late", Count: 2},
		{Platform: false, Health: "offline", Count: 9},
	}, SchemaVersion: 10, SchemaKnown: true}
	got := buildAdminOverview(postgres.AdminOverviewCounts{}, ops, 0, 12, time.Now())
	s := got.Platform.PlatformSensors
	if s.Total != 7 || s.Online != 3 || s.Offline != 2 {
		t.Fatalf("platform sensors = %+v, want total 7 online 3 offline 2", s)
	}
	if got.Platform.SchemaShipped != 12 || got.Platform.SchemaVersion != 10 {
		t.Fatalf("schema = %+v", got.Platform)
	}
	if got.Organizations.WithoutOwnerSample == nil {
		t.Fatal("sample must encode as [] not null")
	}
}

// A count that fails is null and leaves the rest of the overview; zero stays a number.
func TestAdminOverviewAIAutomationsCountFails(t *testing.T) {
	get := func(count func(context.Context) (int, error)) string {
		t.Helper()
		h := NewAdminOverviewHandler(
			func(context.Context, time.Time) (postgres.AdminOverviewCounts, error) {
				return postgres.AdminOverviewCounts{Organizations: 3}, nil
			},
			func(context.Context) (postgres.OpsSnapshot, error) { return postgres.OpsSnapshot{}, nil },
			nil, 0, logger.NewNop()).WithAIAutomationsRefused(count)
		w := httptest.NewRecorder()
		h.Get(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/admin/overview", nil))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"total":3`) {
			t.Fatalf("overview = %d %s", w.Code, w.Body)
		}
		var got struct {
			Platform map[string]json.RawMessage `json:"platform"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return string(got.Platform["ai_automations_owner_refused"])
	}
	if v := get(func(context.Context) (int, error) { return 0, errors.New("away") }); v != "null" {
		t.Errorf("a failed count = %q, want null", v)
	}
	if v := get(func(context.Context) (int, error) { return 0, nil }); v != "0" {
		t.Errorf("none = %q, want 0", v)
	}
}
