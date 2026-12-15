package liveness

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

func TestClosedNoticeText_PlainWords(t *testing.T) {
	title, body := closedNoticeText(1500, 3, 0)
	if title != "1,500 findings closed: their assets are gone" || notifymsg.RawTextProblems(title+" "+body) != nil {
		t.Errorf("many: %q / %q (raw %q)", title, body, notifymsg.RawTextProblems(title+" "+body))
	}
	_, body = closedNoticeText(1, 3, 0)
	if want := "1 open finding (3 critical or known to be exploited) was closed as obsolete, not as fixed"; len(body) < len(want) || body[:len(want)] != want {
		t.Errorf("one: %q", body)
	}
	title, body = closedNoticeText(0, 0, 1)
	if title != "1 asset waits to be marked gone" || body[:len("1 asset met")] != "1 asset met" {
		t.Errorf("held: %q / %q", title, body)
	}
	if _, body = closedNoticeText(2, 0, 1200); !contains(body, "1,200 more assets met the gone rule") {
		t.Errorf("both: %q", body)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
