package tenant

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
)

// store folds one more entry into the stored message the way the notice
// store does, with the stored form read back from JSON.
func store(t *testing.T, existing *notificationdom.Message, e destEntry) (*notificationdom.Message, string, string) {
	t.Helper()
	in := destinationMessage("Ann", []destEntry{e}, 0)
	merged, title, body, err := mergeDestinationNotice(existing, in)
	if err != nil {
		t.Fatal(err)
	}
	if err := merged.Validate(); err != nil {
		t.Fatalf("merged message is not storable: %v", err)
	}
	raw, err := json.Marshal(merged)
	if err != nil {
		t.Fatal(err)
	}
	var back notificationdom.Message
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	return &back, title, body
}

func linesOf(m *notificationdom.Message) []any {
	l, _ := m.Params["lines"].([]any)
	return l
}

func TestMergeDestinationNotice_ThreeIntegrationsOneNotice(t *testing.T) {
	var m *notificationdom.Message
	var body string
	for i, h := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		m, _, body = store(t, m, destEntry{ID: fmt.Sprint("i", i), Name: fmt.Sprint("Hook ", i), Host: h})
	}
	if m.Code != "integration.destination.digest" || len(linesOf(m)) != 3 {
		t.Fatalf("message = %s with %d lines, want a digest of three", m.Code, len(linesOf(m)))
	}
	for _, w := range []string{"Hook 0", "a.example.com", "Hook 2", "c.example.com"} {
		if !strings.Contains(body, w) {
			t.Errorf("body %q lacks %q", body, w)
		}
	}
}

func TestMergeDestinationNotice_SameIntegrationTwiceKeepsTheLastHost(t *testing.T) {
	m, _, _ := store(t, nil, destEntry{ID: "i1", Name: "Hook", Host: "old.example.com"})
	m, title, body := store(t, m, destEntry{ID: "i1", Name: "Hook", Host: "new.example.com"})
	if m.Code != "integration.destination.changed" || strings.Contains(body, "old.example.com") || !strings.Contains(body, "new.example.com") {
		t.Fatalf("code %s title %q body %q, want the single form with the last host", m.Code, title, body)
	}
}

func TestMergeDestinationNotice_AddedThenChangedStaysAdded(t *testing.T) {
	m, _, _ := store(t, nil, destEntry{ID: "i1", Name: "Hook", Host: "old.example.com", Added: true})
	m, _, body := store(t, m, destEntry{ID: "i1", Name: "Hook", Host: "new.example.com"})
	if m.Code != "integration.destination.added" || !strings.Contains(body, "new.example.com") {
		t.Fatalf("code %s body %q, want added with the last host", m.Code, body)
	}
	m, _, _ = store(t, m, destEntry{ID: "i2", Name: "Other", Host: "o.example.com"})
	lines := linesOf(m)
	first := lines[0].(map[string]any)
	if first["code"] != "integration.destination.line.added" {
		t.Errorf("first line = %v, want it to stay added", first["code"])
	}
}

func TestMergeDestinationNotice_NoHostEntryAndMixed(t *testing.T) {
	m, _, _ := store(t, nil, destEntry{ID: "i1", Name: "Chat"})
	m, _, body := store(t, m, destEntry{ID: "i2", Name: "Hook", Host: "h.example.com", Added: true})
	if len(linesOf(m)) != 2 || !strings.Contains(body, "- Chat\n") || !strings.Contains(body, "- Hook (added): h.example.com") {
		t.Fatalf("body = %q", body)
	}
}

func TestMergeDestinationNotice_TwentyFiveShowTwentyAndSayHowManyMore(t *testing.T) {
	var m *notificationdom.Message
	var body string
	long := strings.Repeat("n", maxIntegrationNameRunes)
	for i := 0; i < 25; i++ {
		m, _, body = store(t, m, destEntry{ID: fmt.Sprintf("id-%02d", i), Name: fmt.Sprintf("%s%02d", long[:90], i), Host: strings.Repeat("h", 60) + ".example.com"})
	}
	if m.Code != "integration.destination.digest_more" || len(linesOf(m)) != maxDestinationLines || m.Params["more"] != float64(5) {
		t.Fatalf("code %s lines %d more %v, want 20 lines and 5 more", m.Code, len(linesOf(m)), m.Params["more"])
	}
	if !strings.Contains(body, "and 5 more") {
		t.Errorf("body lacks the count of the rest: %q", body)
	}
	// An integration that is already counted as more is not counted twice.
	m, _, _ = store(t, m, destEntry{ID: "id-24", Name: "again", Host: "x.example.com"})
	if m.Params["more"] != float64(5) {
		t.Errorf("more = %v after a repeat, want 5", m.Params["more"])
	}
	// An integration that is shown can change again.
	m, _, body = store(t, m, destEntry{ID: "id-00", Name: "Renamed", Host: "last.example.com"})
	if len(linesOf(m)) != maxDestinationLines || !strings.Contains(body, "last.example.com") {
		t.Errorf("a shown entry was not updated in place: %q", body)
	}
}

func TestMergeDestinationNotice_NeverStoresMoreThanTheLimit(t *testing.T) {
	var m *notificationdom.Message
	for i := 0; i < 400; i++ {
		m, _, _ = store(t, m, destEntry{ID: fmt.Sprintf("00000000-0000-0000-0000-%012d", i), Name: strings.Repeat("é", maxIntegrationNameRunes), Host: strings.Repeat("h", 250)})
	}
	b, _ := m.ParamsJSON()
	if len(b) > notificationdom.MaxMessageParamsBytes {
		t.Fatalf("params are %d bytes, the limit is %d", len(b), notificationdom.MaxMessageParamsBytes)
	}
	shown := len(linesOf(m))
	more, _ := m.Params["more"].(float64)
	if int(more)+shown != 400 {
		t.Fatalf("shown %d + more %v = %v, want all 400 accounted for", shown, more, float64(shown)+more)
	}
}
