package automation

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func noticeInput(trigger map[string]any) *NotificationInput {
	return &NotificationInput{TenantID: shared.NewID(), WorkflowID: shared.NewID(), RunID: shared.NewID(), NodeKey: "notify 1", TriggerData: trigger}
}

func notice(key, text string, in *NotificationInput) string {
	return (&DefaultNotificationHandler{}).resolveString(map[string]any{key: text}, key, in)
}

// stored is trigger data as a run reads it back: through JSON.
func stored(t *testing.T, data map[string]any) map[string]any {
	t.Helper()
	b, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// The author's text is read once. A placeholder that arrives in a value (a
// finding title a scanner wrote) is text.
func TestNotice_ValuesAreNotTemplates(t *testing.T) {
	for _, s := range []string{"{{.tenant_id}}", "{{ .tenant_id }}", "{{.trigger.severity_justification}}", "{{ finding.url }}",
		"{{.trigger.x}}", "{severity}", "${HOME}", "<%= 7*7 %>", "#{7*7}"} {
		in := noticeInput(map[string]any{"summary": s, "exploitability_details": s, "business_impact": s,
			"severity_justification": "INNER", "finding": map[string]any{"title": s}})
		for range 20 { // the order of the event's keys must not matter
			got := notice("body", "{{.trigger.summary}}|{{ .trigger.business_impact }}|{{.trigger.finding.title}}|{{.trigger.exploitability_details}}", in)
			if want := s + "|" + s + "|" + s + "|" + s; got != want {
				t.Fatalf("value %q came out as %q", s, got)
			}
		}
	}
}

func TestNotice_NamedTextType(t *testing.T) {
	type level string
	if got := notice("body", "{{.trigger.exploitability}}", noticeInput(map[string]any{"exploitability": level("high")})); got != "high" {
		t.Errorf("got %q", got)
	}
}

// Every placeholder that works today keeps working.
func TestNotice_KnownPlaceholders(t *testing.T) {
	in := noticeInput(stored(t, map[string]any{
		"event_type": "ai_triage_completed", "triage_id": "t-1", "finding_id": "f-1", "risk_score": 87.5, "priority_rank": 3,
		"needs_review": true, "validation_warnings": []string{"a", "b"}, "asset_count": 1234567, "error_message": "timeout",
		"finding": map[string]any{"id": "f-1", "title": "SQL injection", "severity": "high", "asset_id": "a-1"},
		"asset":   map[string]any{"id": "a-1", "name": "shop.example.test", "internet_facing": true},
		"assets":  []map[string]any{{"name": "a.example.test"}, {"name": "b.example.test"}},
		"scan":    map[string]any{"status": "completed", "total_findings": 12},
		"changes": map[string]any{"old_status": "new", "new_status": "confirmed"},
	}))
	for text, want := range map[string]string{
		"{{.tenant_id}} {{ .tenant_id }}":      in.TenantID.String() + " " + in.TenantID.String(),
		"{{.run_id}}/{{.workflow_id}}":         in.RunID.String() + "/" + in.WorkflowID.String(),
		"{{.node_key}}":                        "notify_1",
		"{{.trigger.event_type}}":              "ai_triage_completed",
		"{{ .trigger.risk_score }}":            "87.5",
		"{{.trigger.priority_rank}}":           "3",
		"{{.trigger.needs_review}}":            "true",
		"{{.trigger.validation_warnings}}":     "a, b",
		"{{.trigger.asset_count}}":             "1234567",
		"{{.trigger.error_message}}":           "timeout",
		"{{.trigger.finding}}":                 "id: f-1, title: SQL injection, severity: high, asset_id: a-1",
		"{{.trigger.finding.title}}":           "SQL injection",
		"{{.trigger.asset.name}}":              "shop.example.test",
		"{{.trigger.asset}}":                   "id: a-1, name: shop.example.test, internet_facing: true",
		"{{.trigger.assets}}":                  "a.example.test, b.example.test",
		"{{.trigger.scan.total_findings}}":     "12",
		"{{.trigger.changes}}":                 "old_status: new, new_status: confirmed",
		"{{.trigger.changes.new_status}} done": "confirmed done",
		"no placeholder {{":                    "no placeholder {{",
	} {
		if got := notice("body", text, in); got != want {
			t.Errorf("%q = %q, want %q", text, got, want)
		}
	}
}

// A placeholder outside the list, or one this event does not have, stays as
// the author wrote it: the reader sees what is wrong, and no other data of
// the event leaves.
func TestNotice_UnknownPlaceholderStays(t *testing.T) {
	in := noticeInput(map[string]any{"automation_cause": map[string]any{"workflow": "INNER"}, "internal": "INNER",
		"finding": map[string]any{"title": "x", "internal": "INNER"}})
	for _, s := range []string{"{{.trigger.internal}}", "{{.trigger.automation_cause}}", "{{.trigger.finding.internal}}",
		"{{.trigger.finding.title.x}}", "{{.trigger.summary}}", "{{.secrets.x}}", "{{printf \"%s\" .tenant_id}}", "{{finding.title}}", "{{}}"} {
		if got := notice("body", "a "+s+" b", in); got != "a "+s+" b" {
			t.Errorf("%q came out as %q", s, got)
		}
	}
	if got := notice("body", "{{.trigger.finding}}", in); strings.Contains(got, "INNER") {
		t.Errorf("a field outside the list left: %q", got)
	}
}

// Each value is masked before it is cut, and the whole text after.
func TestNotice_MasksCredentials(t *testing.T) {
	body := "Zq7Rk2Vw9Xb4Nc6Mt8Yp3Ls5"
	token := "gh" + "p_" + body
	for pad := maxPlaceholderRunes - 40; pad <= maxPlaceholderRunes; pad++ {
		in := noticeInput(map[string]any{"summary": strings.Repeat("a", pad-1) + " " + token})
		if got := notice("body", "{{.trigger.summary}}", in); strings.Contains(got, body[:8]) {
			t.Fatalf("%d characters before it: a credential left: %q", pad, got[len(got)-60:])
		}
	}
	in := noticeInput(map[string]any{"summary": token[:6], "business_impact": token[6:]})
	if got := notice("title", "{{.trigger.summary}}{{.trigger.business_impact}}", in); strings.Contains(got, body[8:16]) {
		t.Errorf("a credential split across two values left: %q", got)
	}
}

// The link keeps the author's text as it is; a value inside it cannot add a
// parameter, a path or a host.
func TestNotice_Link(t *testing.T) {
	in := noticeInput(map[string]any{"finding_id": "f-1", "summary": "x&admin=1#/../ y"})
	link := "https://app.example.test/findings/{{.trigger.finding_id}}?token=abcdef123456&q={{.trigger.summary}}"
	want := "https://app.example.test/findings/f-1?token=abcdef123456&q=x%26admin%3D1%23%2F..%2F%20y"
	if got := notice("url", link, in); got != want {
		t.Errorf("link = %q, want %q", got, want)
	}
}

func TestNotice_OutputIsBounded(t *testing.T) {
	in := noticeInput(map[string]any{"summary": strings.Repeat("é", 1_000_000)})
	text := strings.Repeat("{{.trigger.summary}}", 5000)
	for key, limit := range map[string]int{"title": 300, "body": 20000, "severity": 50} {
		if n := utf8.RuneCountInString(notice(key, text, in)); n > limit {
			t.Errorf("%s has %d characters, at most %d", key, n, limit)
		}
	}
}
