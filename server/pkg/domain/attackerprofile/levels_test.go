package attackerprofile

import "testing"

func TestCheckCapabilityLevels(t *testing.T) {
	cases := []struct {
		name string
		caps map[string]any
		keep map[string]string
		ok   bool
	}{
		{"known values", map[string]any{"network_access": "internal", "credential_level": "admin"}, nil, true},
		{"empty and missing", map[string]any{"network_access": "", "tools": []any{"osint"}}, nil, true},
		{"nil object", nil, nil, true},
		{"unknown network", map[string]any{"network_access": "dmz"}, nil, false},
		{"unknown credential", map[string]any{"credential_level": "root"}, nil, false},
		{"not a string", map[string]any{"network_access": 3}, nil, false},
		{"stored value unchanged", map[string]any{"network_access": "dmz"}, map[string]string{"network_access": "dmz"}, true},
		{"stored value of another key does not help", map[string]any{"credential_level": "dmz"}, map[string]string{"network_access": "dmz"}, false},
	}
	for _, c := range cases {
		p := CheckCapabilityLevels(c.caps, c.keep)
		if (p == nil) != c.ok {
			t.Errorf("%s: problem = %+v, want ok=%v", c.name, p, c.ok)
		}
	}

	p := CheckCapabilityLevels(map[string]any{"network_access": "<script>"}, nil)
	if p == nil || p.Message() != "capabilities.network_access must be one of: external, internal, physical" {
		t.Errorf("message = %+v", p)
	}
}
