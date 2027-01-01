package sensor

import "testing"

func TestGrantKeepsCapability(t *testing.T) {
	bound := []string{"sast"}
	for c, want := range map[string]bool{
		"sast": true, CapabilitySharedIsolation: true, CapabilityNetConfined: true,
		CapabilityFeedRelay: false, CapabilityValidate: false, CapabilityProxyTest: false, CapabilityReachProbe: false,
	} {
		if got := GrantKeepsCapability(bound, c); got != want {
			t.Errorf("%s: kept %v, want %v", c, got, want)
		}
	}
	if !GrantKeepsCapability(nil, CapabilityFeedRelay) {
		t.Error("no limit keeps everything")
	}
	if GrantKeepsCapability([]string{}, "sast") {
		t.Error("an empty grant keeps no work")
	}
}
