package easmalert

import "testing"

func TestDueSoon(t *testing.T) {
	for _, c := range []struct {
		typ, before, after string
		want               bool
	}{
		{"domain_expiring", "medium", "high", true},
		{"certificate_expiring", "low", "high", true},
		{"certificate_expiring", "medium", "critical", true},
		{"domain_expiring", "high", "high", false},
		{"domain_expiring", "high", "medium", false},
		{"domain_expiring", "low", "medium", false},
		{"port_open", "medium", "high", false},
		{"domain_expired", "medium", "high", false},
	} {
		if got := DueSoon(c.typ, c.before, c.after); got != c.want {
			t.Errorf("%s %s to %s: %v", c.typ, c.before, c.after, got)
		}
	}
}
