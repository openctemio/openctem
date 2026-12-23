package testneed

import (
	"fmt"
	"strings"
	"testing"
)

// recorder notes what Skipf does to a test.
type recorder struct {
	testing.TB
	did string
}

func (r *recorder) Helper()                   {}
func (r *recorder) Skipf(f string, a ...any)  { r.did = "skip: " + fmt.Sprintf(f, a...) }
func (r *recorder) Fatalf(f string, a ...any) { r.did = "fail: " + fmt.Sprintf(f, a...) }

func TestSkipf(t *testing.T) {
	for ci, want := range map[string]string{"": "skip: no tool x", "true": "fail: ", "1": "fail: "} {
		t.Setenv("CI", ci)
		r := &recorder{TB: t}
		Skipf(r, "no %s", "tool x")
		if !strings.HasPrefix(r.did, want) || !strings.Contains(r.did, "no tool x") {
			t.Errorf("CI=%q: %q", ci, r.did)
		}
	}
}
