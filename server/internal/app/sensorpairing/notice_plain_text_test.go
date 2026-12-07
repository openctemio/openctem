package sensorpairing

import (
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

func TestSensorNoticeText_PlainWords(t *testing.T) {
	exp := time.Date(2027, 1, 6, 14, 0, 0, 0, time.UTC)
	cases := map[string]string{
		pairedNoticeBody("edge", "paired", "a@corp", "", "7QK2", "ab12cd34", "internal-network-scanner"): `Sensor "edge" paired by a@corp from an unknown address; fingerprint 7QK2 (ab12cd34), grant profile internal network scanner.`,
		enrolledNoticeBody("edge", "ci", "10.0.0.5", "7QK2", "ab12cd34", "ai-worker"):                    `Sensor "edge" enrolled with token "ci" from 10.0.0.5; fingerprint 7QK2 (ab12cd34), grant profile AI worker.`,
		waitsNoticeBody("edge", "ci", "", "7QK2"):                                                        `Sensor "edge" enrolled with token "ci" from an unknown address; fingerprint 7QK2. Compare it and approve under Sensors > Enrollment tokens.`,
		tokenCreatedNoticeBody("ci", 1, exp, "required", "a@corp"):                                       `Created sensor enrollment token "ci": 1 use, expires 6 Jan 2027 14:00 UTC, approval required (by a@corp).`,
		tokenCreatedNoticeBody("ci", 1500, exp, "automatic", "a@corp"):                                   `Created sensor enrollment token "ci": 1,500 uses, expires 6 Jan 2027 14:00 UTC, approval automatic (by a@corp).`,
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("got  %q\nwant %q", got, want)
		}
		if p := notifymsg.RawTextProblems(got); len(p) != 0 {
			t.Errorf("%q: raw %q", got, p)
		}
	}
	if profileWords("something-new") != "custom" {
		t.Error("unknown profile")
	}
}
