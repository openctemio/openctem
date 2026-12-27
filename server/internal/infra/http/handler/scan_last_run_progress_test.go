package handler

import (
	"encoding/json"
	"testing"

	scansvc "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
)

func TestScanLastRunProgress(t *testing.T) {
	for _, c := range []struct {
		name string
		run  scansvc.LastRun
		want any
	}{
		{"nothing planned yet: absent", scansvc.LastRun{Run: &scanrun.Run{}}, nil},
		{"planned, nothing finished: 0", scansvc.LastRun{Run: &scanrun.Run{TotalSteps: 5}}, 0.0},
		{"two of five steps", scansvc.LastRun{Run: &scanrun.Run{TotalSteps: 5, CompletedSteps: 2}}, 40.0},
	} {
		t.Run(c.name, func(t *testing.T) {
			raw, err := json.Marshal(toScanLastRunResponse(c.run))
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]any
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatal(err)
			}
			if got["progress"] != c.want {
				t.Errorf("progress = %v, want %v", got["progress"], c.want)
			}
		})
	}
}
