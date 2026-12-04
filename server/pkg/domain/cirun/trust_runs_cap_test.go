package cirun

import (
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestRunsPerHourCap(t *testing.T) {
	for _, tc := range []struct {
		n       int
		valid   bool
		applied int
	}{
		{0, true, MaxPipelineRunsPerHour},
		{MinRunsPerHourCap, true, MinRunsPerHourCap},
		{1000, true, 1000},
		{MaxRunsPerHourCap, true, MaxRunsPerHourCap},
		{MinRunsPerHourCap - 1, false, MaxPipelineRunsPerHour},
		{MaxRunsPerHourCap + 1, false, MaxPipelineRunsPerHour},
		{-5, false, MaxPipelineRunsPerHour},
	} {
		r := Rules{Owners: []string{"acme"}, MaxRunsPerHour: tc.n}
		err := r.validate()
		if (err == nil) != tc.valid || (err != nil && !errors.Is(err, shared.ErrValidation)) {
			t.Errorf("max_runs_per_hour %d: err %v, want valid=%v", tc.n, err, tc.valid)
		}
		c := TrustConfig{Rules: r}
		if got := c.RunsPerHourCap(); got != tc.applied {
			t.Errorf("max_runs_per_hour %d: cap %d, want %d", tc.n, got, tc.applied)
		}
	}
}
