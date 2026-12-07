package threatalert

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/advisory"
)

// CISA's SSVC exploitation value is exploitation evidence: active scores like
// an in-the-wild report, poc like a public proof of concept, none and any
// other value score nothing, and the strongest evidence still wins.
func TestExploitationPointsSSVC(t *testing.T) {
	half := 0.5
	cases := []struct {
		name  string
		v     Vuln
		want  int
		basis string
	}{
		{"active", Vuln{SSVCExploitation: "active"}, 40, BasisSSVCActive},
		{"poc", Vuln{SSVCExploitation: "poc"}, 20, BasisPoCPublic},
		{"none", Vuln{SSVCExploitation: "none"}, 0, ""},
		{"empty", Vuln{}, 0, ""},
		{"unknown value is ignored", Vuln{SSVCExploitation: "weaponised"}, 0, ""},
		{"upper case is not a value", Vuln{SSVCExploitation: "ACTIVE"}, 0, ""},
		{"poc below KEV", Vuln{SSVCExploitation: "poc", InKEV: true}, 40, BasisKEV},
		{"KEV ransomware still adds", Vuln{SSVCExploitation: "active", InKEV: true, KEVRansomware: true}, 45, BasisKEV},
		{"poc does not lower a weaponised card", Vuln{SSVCExploitation: "poc", Exploitation: advisory.ExploitWeaponised}, 30, BasisWeaponised},
		{"active beats a weaponised card", Vuln{SSVCExploitation: "active", Exploitation: advisory.ExploitWeaponised}, 40, BasisSSVCActive},
		{"poc ties EPSS high, first basis kept", Vuln{SSVCExploitation: "poc", EPSS: &half}, 20, BasisPoCPublic},
	}
	for _, c := range cases {
		got, basis := exploitationPoints(c.v)
		if got != c.want || basis != c.basis {
			t.Errorf("%s: %d %q, want %d %q", c.name, got, basis, c.want, c.basis)
		}
	}
}

func TestPublicExploitSSVC(t *testing.T) {
	for v, want := range map[string]bool{"active": true, "poc": true, "none": false, "": false, "x": false} {
		if got := (Vuln{SSVCExploitation: v}).PublicExploit(); got != want {
			t.Errorf("ssvc %q: PublicExploit %v, want %v", v, got, want)
		}
	}
}
