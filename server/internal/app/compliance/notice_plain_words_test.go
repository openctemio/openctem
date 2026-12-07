package compliance

import "testing"

func TestRetestResultWords(t *testing.T) {
	for in, want := range map[string]string{"passed": "passed", "in_progress": "in progress", "": "completed", "weird_code": "completed"} {
		if got := retestResultWords(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
