package server

import (
	"testing"

	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
)

func TestReadinessToolStatus(t *testing.T) {
	cases := []struct {
		name string
		in   sensordom.ToolAvailability
		want sensordom.ToolStatus
	}{
		{"no sensor has it", sensordom.ToolAvailability{Status: sensordom.ToolNoSensor}, sensordom.ToolNoSensor},
		{"a sensor has it but may not run it", sensordom.ToolAvailability{Status: sensordom.ToolNoSensor, SensorsExcluded: 1}, scanapp.ToolNotAllowed},
		{"another sensor runs it", sensordom.ToolAvailability{Status: sensordom.ToolReady, SensorsExcluded: 1}, sensordom.ToolReady},
	}
	for _, tc := range cases {
		if got := readinessToolStatus(tc.in); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}
