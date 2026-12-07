package handler

import (
	"strings"
	"testing"

	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

func TestExclusionReducedMessage(t *testing.T) {
	for _, a := range []string{"shortened", "removed", "deactivated"} {
		m := exclusionReducedMessage(a, "domain", "x.example")
		if m.Code != "scope.exclusion_"+a || m.Params["type"] != "domain" || m.Params["pattern"] != "x.example" {
			t.Errorf("%s: %+v", a, m)
		}
	}
}

func TestT2DurationMessage(t *testing.T) {
	m := t2DurationMessage("90d", "audit")
	if m.Code != "scope.t2_duration_changed" || m.Params["reason"] != "audit" {
		t.Errorf("90d: %+v", m)
	}
	if d, _ := m.Params["duration"].(*notificationdom.Message); d == nil || d.Code != "scope.t2_duration.days" || d.Params["days"] != 90 {
		t.Errorf("90d duration: %+v", m.Params["duration"])
	}
	p := t2DurationMessage("permanent", "r")
	if n, _ := p.Params["duration"].(*notificationdom.Message); n == nil || n.Code != "scope.t2_duration.permanent" {
		t.Errorf("permanent: %+v", p)
	}
}

// The English body says the duration in words, never the stored code, and
// names no tier code.
func TestT2DurationText_PlainWords(t *testing.T) {
	for in, want := range map[string]string{"30d": "30 days", "7d": "7 days", "365d": "365 days", "permanent": "permanent"} {
		got := t2DurationText(in, "yearly review")
		if !strings.Contains(got, "may last to "+want+".") {
			t.Errorf("%s: %q", in, got)
		}
		if p := notifymsg.RawTextProblems(got); len(p) != 0 {
			t.Errorf("%s: raw codes %q in %q", in, p, got)
		}
	}
}
