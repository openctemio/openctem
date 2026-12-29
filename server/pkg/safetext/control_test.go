package safetext

import "testing"

func TestIsOneLineAndIsPlainLines(t *testing.T) {
	for _, tc := range []struct {
		in         string
		one, lines bool
	}{
		{"", true, true},
		{"Nguyễn Văn Ánh", true, true},
		{"A\u0301nh 😀", true, true},
		{"a\nb\r\n\tc", false, true},
		{"a\x00b", false, false},
		{"a\x1bb", false, false},
		{"a\x7fb", false, false},
		{"a\u0085b", false, false},
	} {
		if got := IsOneLine(tc.in); got != tc.one {
			t.Errorf("IsOneLine(%q) = %v", tc.in, got)
		}
		if got := IsPlainLines(tc.in); got != tc.lines {
			t.Errorf("IsPlainLines(%q) = %v", tc.in, got)
		}
	}
}
