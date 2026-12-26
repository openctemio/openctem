package activity

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

type eventCapture struct{ data []any }

func (c *eventCapture) BroadcastActivity(_ string, data any, _ string) { c.data = append(c.data, data) }

// The live event of an activity hides what the page of the finding hides.
func TestActivityEvent_ReasonWithoutSecret(t *testing.T) {
	a, err := vulnerability.NewFindingActivity(shared.NewID(), shared.NewID(), vulnerability.ActivityRetestCompleted, nil,
		vulnerability.ActorTypeSystem, map[string]any{"outcome": "still_vulnerable", "reason": "answered with password=Kettle7Quarry"}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	got := &eventCapture{}
	(&FindingActivityService{broadcaster: got}).broadcastActivityEvent(context.Background(), a)
	raw, err := json.Marshal(got.data)
	if err != nil || len(got.data) != 1 {
		t.Fatalf("%d events, %v", len(got.data), err)
	}
	if strings.Contains(string(raw), "Kettle7") || !strings.Contains(string(raw), "still_vulnerable") {
		t.Errorf("event: %s", raw)
	}
	if a.Changes()["reason"] != "answered with password=Kettle7Quarry" {
		t.Error("the stored activity changed")
	}
}
