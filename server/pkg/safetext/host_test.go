package safetext

import (
	"strings"
	"testing"
)

func TestPlainHost(t *testing.T) {
	for in, want := range map[string]string{
		"Hooks.Example.com":         "hooks.example.com",
		"hec.example.com:8088":      "hec.example.com:8088",
		"[::1]:8088":                "[::1]:8088",
		"":                          "",
		"hooks.example.com/x":       "",
		"https://hooks.example.com": "",
		"u@hooks.example.com":       "",
		"hooks.example.com?k=v":     "",
		"a b":                       "",
		"host\x00":                  "",
		"hôst.example.com":          "",
		strings.Repeat("a", 300):    "",
	} {
		if got := PlainHost(in); got != want {
			t.Errorf("PlainHost(%q) = %q, want %q", in, got, want)
		}
	}
}
