package tenant

import "testing"

// An organization that never saved vulnerability matching reads it on (the
// section is absent); a saved choice is kept (research note 549 F23).
func TestVulnMatching_NeverSavedReadsOn(t *testing.T) {
	got, errs := SettingsFromMapChecked(map[string]any{"closure": map[string]any{"mode": "review"}})
	if len(errs) != 0 || !got.VulnMatching.Enabled {
		t.Fatalf("absent section: enabled = %v (%v), want on", got.VulnMatching.Enabled, errs)
	}
	got, _ = SettingsFromMapChecked(map[string]any{"vuln_matching": map[string]any{"enabled": false}})
	if got.VulnMatching.Enabled {
		t.Fatal("saved off read as on")
	}
	got, _ = SettingsFromMapChecked(map[string]any{"vuln_matching": map[string]any{"enabled": true, "min_severity": "medium"}})
	if !got.VulnMatching.Enabled || got.VulnMatching.MinSeverity != "medium" {
		t.Fatalf("saved on: %+v", got.VulnMatching)
	}
}
