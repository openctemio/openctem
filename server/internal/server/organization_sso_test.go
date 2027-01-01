package server

import "testing"

// Return addresses are built from the scheme and host of the public address,
// and from nothing else of it.
func TestOriginOf(t *testing.T) {
	for in, want := range map[string]string{
		"https://app.example.com":             "https://app.example.com",
		" https://app.example.com/x?y=1#z ":   "https://app.example.com",
		"http://user@localhost:3000/":         "http://localhost:3000",
		"":                                    "",
		"app.example.com":                     "",
		"javascript:alert(1)":                 "",
		"ftp://app.example.com":               "",
		"https:///auth/sso/callback/entra_id": "",
	} {
		if got := originOf(in); got != want {
			t.Errorf("originOf(%q) = %q, want %q", in, got, want)
		}
	}
}
