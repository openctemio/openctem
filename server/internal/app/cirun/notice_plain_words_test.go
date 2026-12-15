package cirun

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

func TestLoosenedWords(t *testing.T) {
	got := loosenedWords([]string{"fail_on_kev", "baseline_on_first_run", "brand_new_code"})
	want := "known exploited vulnerabilities no longer fail a run, the first run sets a baseline, brand new code"
	if got != want {
		t.Errorf("got %q want %q", got, want)
	}
	if p := notifymsg.RawTextProblems(got); len(p) != 0 {
		t.Errorf("raw %q", p)
	}
}
