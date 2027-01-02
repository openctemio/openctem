package handler

import (
	"context"
	"testing"

	easmapp "github.com/openctemio/openctem/server/internal/app/easm"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The settings say what a scan does with a Not decided asset on each kind
// of sensor, as the gate applies it.
func TestScopeSettings_NotDecidedScansPerSensorKind(t *testing.T) {
	cases := []struct {
		name, setting string
		managed       bool
		own, platform string
	}{
		{"hosted, low impact", "low_impact", true, "full", "low_impact"},
		{"hosted, full", "full", true, "full", "full"},
		{"hosted, off", "off", true, "off", "off"},
		{"self-hosted, low impact", "low_impact", false, "full", ""},
		{"self-hosted, off", "off", false, "off", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gate := easmapp.NewActiveGate(nil, nil, nil, nil)
			gate.SetUnclassified(func(context.Context, shared.ID) (string, error) { return c.setting, nil }, nil)
			gate.SetManagedService(c.managed)
			h := &ScopeHandler{}
			h.SetNotDecidedReader(gate)
			got := h.notDecidedScans(context.Background(), shared.NewID().String())
			if got == nil || got.OwnSensors != c.own || got.PlatformSensors != c.platform {
				t.Fatalf("got %+v, want own %q platform %q", got, c.own, c.platform)
			}
		})
	}
}
