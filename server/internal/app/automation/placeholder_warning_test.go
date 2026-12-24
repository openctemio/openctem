package automation

import (
	"slices"
	"strings"
	"testing"

	automationdom "github.com/openctemio/openctem/server/pkg/domain/automation"
)

// The check of a draft names every placeholder of a notification step that
// would be sent as written.
func TestPlaceholderWarnings(t *testing.T) {
	step := func(cfg map[string]any) *automationdom.Node {
		return &automationdom.Node{NodeKey: "n", NodeType: automationdom.NodeTypeNotification,
			Config: automationdom.NodeConfig{NotificationType: automationdom.NotificationTypeSlack, NotificationConfig: cfg}}
	}
	known := []string{"{{.tenant_id}}", "{{ .run_id }}", "{{.workflow_id}}", "{{.node_key}}", "{{.trigger.assets}}"}
	for _, v := range triggerValues {
		known = append(known, "{{.trigger."+v+"}}")
	}
	for o, fields := range triggerObjects {
		known = append(known, "{{.trigger."+o+"}}")
		for _, f := range fields {
			known = append(known, "{{.trigger."+o+"."+f+"}}")
		}
	}
	if got := placeholderWarnings(step(map[string]any{"title": "plain { text }", "body": strings.Join(known, " ")})); len(got) != 0 {
		t.Fatalf("known names warned about: %+v", got)
	}

	unknown := []string{"{{.trigger.internal}}", "{{finding.title}}", "{{.trigger.finding.owner}}", "{{.trigger.summary.x}}", "{{ .secrets.key }}"}
	for i, key := range []string{"title", "body", "severity", "url", "body"} {
		got := placeholderWarnings(step(map[string]any{key: "a " + unknown[i] + " b {{.run_id}}"}))
		if len(got) != 1 || got[0].Code != "PLACEHOLDER_UNKNOWN" || got[0].NodeKey != "n" || !strings.Contains(got[0].Message, unknown[i]) || strings.Contains(got[0].Message, "run_id") {
			t.Errorf("%s with %s: %+v", key, unknown[i], got)
		}
	}
	got := placeholderWarnings(step(map[string]any{"title": "{{x}} {{x}}", "body": "{{y}} {{x}}"}))
	if len(got) != 1 || strings.Count(got[0].Message, "{{x}}") != 1 || !strings.Contains(got[0].Message, "{{y}}") {
		t.Errorf("one warning for the step, each name once: %+v", got)
	}
	if !slices.Equal(unknownPlaceholders(strings.Repeat("{{x}}", 3)), []string{"{{x}}"}) {
		t.Error("a name is listed once")
	}
}
