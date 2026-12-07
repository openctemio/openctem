package finding

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

func TestApprovalNoticeWords(t *testing.T) {
	for in, want := range map[string]string{
		requestsWait(1):       "1 finding request waits for your decision",
		requestsWait(1500):    "1,500 finding requests wait for your decision",
		decisionsMadeByOne(1): "1 decision was made by one person",
		decisionsMadeByOne(2): "2 decisions were made by one person",
		digestTitle(0, 3):     "3 decisions were made by one person",
		digestTitle(2, 3):     "2 finding requests wait for your decision",
		riskFieldWords([]string{"criticality", "crown_jewel", "weird thing"}): "criticality, crown jewel, other",
		signalWords("kev_added"): "added to the known exploited list",
		signalWords("nope_x"):    "other change",
	} {
		if in != want {
			t.Errorf("got %q want %q", in, want)
		}
		if p := notifymsg.RawTextProblems(in); len(p) != 0 {
			t.Errorf("%q raw %q", in, p)
		}
	}
}
