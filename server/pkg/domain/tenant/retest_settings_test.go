package tenant

import (
	"encoding/json"
	"testing"
)

// auto_resolve is a tri-state: never saved reads on (the closing mode then
// decides), a saved value is kept, and "never saved" is not written back.
func TestRetestSettings_AutoResolveNeverSavedReadsOn(t *testing.T) {
	var unset RetestSettings
	if !unset.EffectiveAutoResolve() {
		t.Fatal("never saved: want on")
	}
	off, on := false, true
	if (RetestSettings{AutoResolve: &off}).EffectiveAutoResolve() {
		t.Fatal("saved off: want off")
	}
	if !(RetestSettings{AutoResolve: &on}).EffectiveAutoResolve() {
		t.Fatal("saved on: want on")
	}

	// A new organization's settings do not store a value nobody chose.
	raw, err := json.Marshal(DefaultSettings().Retest)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["auto_resolve"]; ok {
		t.Fatalf("default retest settings store auto_resolve: %s", raw)
	}

	// A stored false survives a round trip as a choice.
	var got RetestSettings
	if err := json.Unmarshal([]byte(`{"auto_resolve":false}`), &got); err != nil {
		t.Fatal(err)
	}
	if got.AutoResolve == nil || got.EffectiveAutoResolve() {
		t.Fatalf("stored false read as %+v", got)
	}
}
