package command

import "testing"

func TestInternalRoute(t *testing.T) {
	for path, want := range map[string]string{
		"direct": "direct", "public:p1": "direct", "all:p1": "p1", "all:p2": "p2",
		"": "", "all": "", "all:": "", "public:": "", "sideways": "", "other:p1": "",
	} {
		if got := InternalRoute(path); got != want {
			t.Errorf("InternalRoute(%q) = %q, want %q", path, got, want)
		}
	}
}
