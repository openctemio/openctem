package automation

import (
	"strings"
	"testing"

	integrationdom "github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A receiver tells the message of a step from a test, finds its finding, and
// drops the second copy of the same step of the same run.
func TestDirectMessageNamesItsEventAndFinding(t *testing.T) {
	finding := shared.NewID()
	in := noticeInput(map[string]any{"finding": map[string]any{"id": finding.String()}})
	got := directMessage(in, "channel")
	if got.EventType != string(integrationdom.EventTypeWorkflowNotification) || got.FindingID != finding.String() {
		t.Errorf("event %q, finding %q", got.EventType, got.FindingID)
	}
	if got.IntegrationID != "channel" || got.TenantID != in.TenantID.String() {
		t.Errorf("sent to %q of %q", got.IntegrationID, got.TenantID)
	}

	if again := directMessage(in, "channel"); again.IdempotencyKey != got.IdempotencyKey {
		t.Errorf("the same step of the same run: %q, then %q", got.IdempotencyKey, again.IdempotencyKey)
	}
	step, run := *in, *in
	step.NodeKey, run.RunID = "notify 2", shared.NewID()
	for name, other := range map[string]*NotificationInput{"another step": &step, "another run": &run} {
		if directMessage(other, "channel").IdempotencyKey == got.IdempotencyKey {
			t.Errorf("%s has the same key", name)
		}
	}
}

// The key is sent as a header, and a step may be named anything.
func TestDirectMessageKeyFitsAHeader(t *testing.T) {
	in := noticeInput(nil)
	in.NodeKey = "báo\r\nX-Injected: 1 " + strings.Repeat("a", 100)
	key := directMessage(in, "channel").IdempotencyKey
	if len(key) > 64 || strings.Trim(key, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
		t.Errorf("key %q", key)
	}
}

func TestDirectMessageWithoutOneFinding(t *testing.T) {
	for name, trigger := range map[string]map[string]any{
		"no finding":   {"scan": map[string]any{"run_id": shared.NewID().String()}},
		"not an id":    {"finding": map[string]any{"id": "x"}},
		"two findings": {"finding": map[string]any{"id": shared.NewID().String()}, "finding_id": shared.NewID().String()},
	} {
		if got := directMessage(noticeInput(trigger), "channel").FindingID; got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
}
