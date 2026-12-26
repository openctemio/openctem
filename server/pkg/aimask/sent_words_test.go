package aimask

import "testing"

func TestOrdinaryWords(t *testing.T) {
	for in, want := range map[string]bool{
		"production": true, "session_id": true, "db01.example.com": true, "/api/v1/users/": true, "getUserById": true,
		"-----": true, "https://portal.example.com/x": true, "HTTPServer": true, "mật khẩu": true, "": true,
		"first77part": false, "s3ss10n": false, "qwjzkxpl": false, "QzXvKq": false, "123456": false, "1234 5678 9012": false,
		"a1 b2 c3": false, "S e c r e t": false, "p@$$w0rd!": false, "!@#$%^": false,
	} {
		if got := ordinaryWords([]rune(in)); got != want {
			t.Errorf("%q: %v", in, got)
		}
	}
}
