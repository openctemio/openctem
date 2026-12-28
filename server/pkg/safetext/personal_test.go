package safetext

import (
	"strings"
	"testing"
)

func TestMaskPersonal(t *testing.T) {
	cases := map[string]string{
		"call 0901234567 now":                "call *** now",
		"call 0901 234 567 100 times":        "call *** 100 times",
		"tel. (024) 3825 1234":               "tel. ***",
		"tel +84 90-123-4567, ask":           "tel ***, ask",
		"tel-0901234567":                     "tel-***",
		"user_0901234567":                    "user_***",
		"id 001203004567 of a@example.com":   "id *** of " + EmailMask + "@example.com",
		"old id 123456789.":                  "old id ***.",
		"card 4111 1111 1111 1111":           "card ***",
		"card 4111-1111-1111-1111 exp 12/27": "card *** exp 12/27",
		"card 4111111111111111":              "card ***",
		"amex 3782 822463 10005":             "amex ***",
		"ssn 078-05-1120":                    "ssn ***",
		"two: 0901234567, 0912345678":        "two: ***, ***",
	}
	for in, want := range cases {
		if got := MaskPersonal(in); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
		if got := MaskPersonal(MaskPersonal(in)); got != want {
			t.Errorf("%q: a second pass changes it to %q", in, got)
		}
	}
}

func TestMaskPersonal_LeavesOtherNumbers(t *testing.T) {
	for _, s := range []string{
		"CVE-2026-12345 and CVE-2026-1234567", "fix before 2026-12-24 10:30", "on 01-02-2026 10:30",
		"openssl 3.0.13, build 10.0.19041.1234", "host 192.168.100.200:8443", "2021 2022 2023 2024 2025",
		"12345678-1234-1234-1234-123456789012", "commit 0123456789abcdef0123456789abcdef01234567",
		"migrations/20261224103000_users.up.sql", "13,000 findings on 250 hosts", "ticket SEC-12345", "port 65535",
		"score 0.123456789012", "",
	} {
		if got := MaskPersonal(s); got != s {
			t.Errorf("%q became %q", s, got)
		}
	}
}

func TestMaskPersonalMoving(t *testing.T) {
	s := "jane.doe@example.com, 0912 345 678: the matched place"
	at := strings.Index(s, "matched")
	end, inside := at+len("matched"), strings.Index(s, "345")
	got := MaskPersonalMoving(s, &at, &end, &inside, nil)
	if got != MaskPersonal(s) || got[at:end] != "matched" || got[inside:inside+3] != NumberMask {
		t.Errorf("%q %d %d %d", got, at, end, inside)
	}
}
