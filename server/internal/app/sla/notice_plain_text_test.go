package sla

import (
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/controller"
	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

// SLA notices say spans and times in words ("51 hours left", "4 Jan 2026
// 12:00 UTC"), never a Go duration ("51h0m0s") or an RFC 3339 stamp.
func TestSLANoticeText_PlainWords(t *testing.T) {
	ev := newWarningEvent()
	ev.FindingTitle = "Outdated library"
	w, err := buildWarningParams(ev)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(w.Title, "(51 hours left)") || !strings.Contains(w.Body, "(4 Jan 2026 12:00 UTC)") {
		t.Errorf("warning: %q / %q", w.Title, w.Body)
	}
	b, err := buildBreachParams(controller.SLABreachEvent{TenantID: ev.TenantID, FindingID: ev.FindingID, FindingTitle: "Outdated library",
		SLADeadline: ev.SLADeadline, OverdueDuration: 4*24*time.Hour + 90*time.Minute, At: ev.At})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.Title, "(overdue 4 days)") {
		t.Errorf("breach: %q", b.Title)
	}
	for _, s := range []string{w.Title, w.Body, b.Title, b.Body} {
		if p := notifymsg.RawTextProblems(s); len(p) != 0 || strings.Contains(s, "T12:00:00Z") {
			t.Errorf("raw %q in %q", p, s)
		}
	}
}
