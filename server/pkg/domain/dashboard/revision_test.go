package dashboard

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func noteWidget(id, text string) Widget {
	return Widget{WidgetType: "note", W: 6, H: 1, Config: map[string]any{
		"v": 2, "id": id, "data": map[string]any{"kind": "note", "text": text},
		"viz": map[string]any{"type": "note", "options": map[string]any{}},
	}}
}

// The revision follows what a save replaces, and nothing else.
func TestRevision(t *testing.T) {
	d, err := NewDashboard(shared.NewID(), shared.NewID(), "Mine", "", 4, []Widget{noteWidget("w_a", "one")})
	if err != nil {
		t.Fatal(err)
	}
	rev := d.Revision()
	if rev == "" {
		t.Fatal("no revision")
	}

	// As stored and read back, with a new default, schedule and time.
	raw, _ := json.Marshal(d.Widgets())
	var widgets []Widget
	if err := json.Unmarshal(raw, &widgets); err != nil {
		t.Fatal(err)
	}
	stored := Reconstruct(Stored{
		ID: d.ID(), TenantID: d.TenantID(), UserID: d.UserID(), Name: "Mine", Columns: 4, Widgets: widgets,
		IsDefault: true, Position: 3, Schedule: Schedule{Interval: Interval1h}, UpdatedAt: time.Now().Add(time.Hour),
	})
	if stored.Revision() != rev {
		t.Error("the stored copy has another revision than the one written")
	}

	for name, change := range map[string]func(*Dashboard) error{
		"name":        func(x *Dashboard) error { return x.Update("Other", "", 4, x.Widgets()) },
		"description": func(x *Dashboard) error { return x.Update("Mine", "why", 4, x.Widgets()) },
		"columns":     func(x *Dashboard) error { return x.Update("Mine", "", 3, x.Widgets()) },
		"widget text": func(x *Dashboard) error { return x.Update("Mine", "", 4, []Widget{noteWidget("w_a", "two")}) },
		"no widgets":  func(x *Dashboard) error { return x.Update("Mine", "", 4, nil) },
	} {
		x := *d
		if err := change(&x); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if x.Revision() == rev {
			t.Errorf("a changed %s kept the revision", name)
		}
	}
}
