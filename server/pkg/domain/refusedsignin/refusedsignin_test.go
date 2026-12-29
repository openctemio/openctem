package refusedsignin

import (
	"strings"
	"testing"
	"time"
)

func TestWholeAddress(t *testing.T) {
	for in, want := range map[string]string{
		"person@example.com":                     "person@example.com",
		"  Person+x@Mail.Example.COM ":           "person+x@mail.example.com",
		"o'neil@a.example.com":                   "o'neil@a.example.com",
		"person@vi\u0065\u0323t.example":         "person@vi\u1eb9t.example",
		"person":                                 "",
		"person@":                                "",
		"@example.com":                           "",
		"person@localhost":                       "",
		"a@b@example.com":                        "",
		"Secret Pass@example.com":                "",
		"Name <person@example.com>":              "",
		"person@example.com, b@example.c":        "",
		"person@exam\nple.com":                   "",
		"per\x00son@example.com":                 "",
		"P@ss!w0rd":                              "",
		strings.Repeat("a", 65) + "@example.com": "",
		"a@" + strings.Repeat(strings.Repeat("b", 60)+".", 5) + "example": "",
	} {
		got, ok := WholeAddress(in)
		if got != want || ok != (want != "") {
			t.Errorf("WholeAddress(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
}

func TestDaysKept(t *testing.T) {
	now := time.Date(2026, 3, 31, 23, 30, 0, 0, time.FixedZone("east", 7*3600)) // 16:30 UTC
	if d := Day(now); !d.Equal(time.Date(2026, 3, 31, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("day %v", d)
	}
	if d := OldestDay(now); !d.Equal(time.Date(2026, 3, 2, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("oldest day kept %v, want 30 days with today", d)
	}
}

func TestReasonValid(t *testing.T) {
	if NotKept.Valid() || Reason("other").Valid() || !ResetDomainLapsed.Valid() {
		t.Fatal("only the listed reasons can be recorded, the day marker is not one")
	}
}
