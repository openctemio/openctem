package businessunit

import "testing"

func TestCriticalityLowered(t *testing.T) {
	for _, c := range []struct {
		from, to string
		want     bool
	}{
		{"critical", "high", true}, {"high", "low", true}, {"medium", "low", true},
		{"low", "critical", false}, {"high", "high", false}, {"high", "", false},
		{"high", "bogus", false}, {"", "low", false},
	} {
		if got := CriticalityLowered(c.from, c.to); got != c.want {
			t.Errorf("CriticalityLowered(%q, %q) = %v, want %v", c.from, c.to, got, c.want)
		}
	}
}
