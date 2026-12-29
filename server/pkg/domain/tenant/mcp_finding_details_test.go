package tenant

import (
	"testing"
	"time"
)

// Saving the whole policy leaves the details switch as it is, both ways: an
// old page or script that does not know the switch changes nothing about it.
func TestUpdateMCPSettings_KeepsTheDetailsSwitch(t *testing.T) {
	at := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	on := &MCPFindingDetails{At: at, By: "owner"}
	for name, tc := range map[string]struct{ stored, sent, want *MCPFindingDetails }{
		"on stays on":           {on, nil, on},
		"off cannot be widened": {nil, on, nil},
		"another date is lost":  {on, &MCPFindingDetails{At: at.Add(-time.Hour), By: "x"}, on},
	} {
		t.Run(name, func(t *testing.T) {
			tn, err := NewTenant("Example", "example", "u1")
			if err != nil {
				t.Fatal(err)
			}
			settings := tn.TypedSettings()
			settings.MCP.FindingDetails = tc.stored
			if err := tn.UpdateSettings(settings); err != nil {
				t.Fatal(err)
			}
			if err := tn.UpdateMCPSettings(MCPSettings{AnyClient: true, FindingDetails: tc.sent}); err != nil {
				t.Fatal(err)
			}
			got := tn.TypedSettings().MCP
			if !got.AnyClient {
				t.Fatal("the policy was not saved")
			}
			if (got.FindingDetails == nil) != (tc.want == nil) || tc.want != nil && *got.FindingDetails != *tc.want {
				t.Fatalf("switch is %+v, want %+v", got.FindingDetails, tc.want)
			}
		})
	}
}
