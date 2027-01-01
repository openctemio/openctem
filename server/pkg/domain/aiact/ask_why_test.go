package aiact

import "testing"

func TestWhyAsks(t *testing.T) {
	const triage, del = "findings:status", "findings:delete"
	cases := []struct {
		name string
		s    Settings
		perm string
		acts []Group
		want AskCause
	}{
		{"a change that runs: only the person's switch can ask", Settings{}, triage, nil, AskYourSetting},
		{"the organization asks for every change", Settings{Mode: ModeAskAll}, triage, nil, AskOrganization},
		{"the organization asks for this kind", Settings{Groups: map[Group]Way{GroupStatus: WayAsk}}, triage, nil, AskOrganization},
		{"the organization asks for many at once", Settings{Groups: map[Group]Way{GroupBulk: WayAsk}}, triage, []Group{GroupBulk}, AskOrganization},
		{"a delete for good", Settings{}, del, nil, AskAlways},
		{"a delete for good where the organization asks too", Settings{Mode: ModeAskAll}, del, nil, AskAlways},
		{"widening the scan scope", Settings{}, "attack_surface:scope:write", []Group{GroupAssets}, AskAlways},
	}
	for _, c := range cases {
		if got := WhyAsks(c.s, c.perm, c.acts...); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
