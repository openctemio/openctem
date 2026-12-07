package notifymsg

import (
	"testing"
	"time"
)

func TestCount(t *testing.T) {
	for in, want := range map[int64]string{0: "0", 7: "7", 999: "999", 1000: "1,000", 1500: "1,500",
		2147483647: "2,147,483,647", -12345: "-12,345"} {
		if got := Count(in); got != want {
			t.Errorf("Count(%d) = %q, want %q", in, got, want)
		}
	}
	if got := Count(uint64(6442450941)); got != "6,442,450,941" {
		t.Errorf("Count(uint64) = %q", got)
	}
}

func TestCounted(t *testing.T) {
	if got := Counted(1, "host", "hosts"); got != "1 host" {
		t.Errorf("one: %q", got)
	}
	if got := Counted(0, "host", "hosts"); got != "0 hosts" {
		t.Errorf("zero: %q", got)
	}
	if got := Counted(2500, "host", "hosts"); got != "2,500 hosts" {
		t.Errorf("many: %q", got)
	}
}

func TestDurationWords(t *testing.T) {
	for d, want := range map[time.Duration]string{
		71 * time.Hour: "71 hours", 72 * time.Hour: "3 days", 15 * time.Minute: "15 minutes",
		90 * time.Second: "90 seconds", time.Hour: "60 minutes", 24 * time.Hour: "24 hours",
	} {
		if got := DurationWords(d); got != want {
			t.Errorf("DurationWords(%s) = %q, want %q", d, got, want)
		}
	}
}

func TestRawTextProblems(t *testing.T) {
	raw := []string{
		"ip_address 2001:db8::6",
		"lookup.asn is paused",
		"2147483647 hosts confirmed",
		"may last to 30d",
		"intrusive (t2) scope entries",
		"Tier peer, 1 approval(s) needed",
		"paused on 1 assets",
		"71h0m0s left",
	}
	for _, s := range raw {
		if len(RawTextProblems(s)) == 0 {
			t.Errorf("%q: no problem found", s)
		}
	}
	plain := []string{
		"IP address 2001:db8::6",
		"Network ownership lookup is paused on 1 asset",
		"2,147,483,647 hosts confirmed, 3 likely",
		"An owner changed how long intrusive scope entries may last to 30 days. Reason: audit.",
		"Peer review, 1 approval needed.",
		"71 hours left",
	}
	for _, s := range plain {
		if p := RawTextProblems(s); len(p) != 0 {
			t.Errorf("%q: unexpected problems %q", s, p)
		}
	}
}

func TestTimeDateList(t *testing.T) {
	at := time.Date(2027, 1, 6, 14, 5, 0, 0, time.FixedZone("x", 3600))
	if got := Time(at); got != "6 Jan 2027 13:05 UTC" {
		t.Errorf("Time = %q", got)
	}
	if got := Date(at); got != "6 Jan 2027" {
		t.Errorf("Date = %q", got)
	}
	for in, want := range map[string][]string{"": nil, "a": {"a"}, "a and b": {"a", "b"}, "a, b and c": {"a", "b", "c"}} {
		if got := List(want); got != in {
			t.Errorf("List(%v) = %q, want %q", want, got, in)
		}
	}
	for _, raw := range []string{"until 2027-01-06T14:00:00Z", "user 0b5b3a9e-6a6e-4f55-9d1c-1f0f6a8a2c11 joined"} {
		if len(RawTextProblems(raw)) == 0 {
			t.Errorf("%q: no problem found", raw)
		}
	}
}
