package safetext

import (
	"math/rand/v2"
	"strings"
	"testing"
)

// SECURITY: the quick look never skips a text in which the rules find something.
func TestMayHoldSecret(t *testing.T) {
	pieces := []string{
		"api_key", "ApiKey", "access-key", "secretkey", "client_secret", "PRIVATE_KEY", "access_token", "idToken", "auth_token",
		"secret", "Password", "passwd", "PWD", "token", "auth", "Authorization", "bearer", "BEARER", "basic", "Cookie", "Set-Cookie", "\\ncookie",
		":", "=", " : ", " = ", "\"", "\\\"", "'", " ", "\t", "\n", "\r\n", ";", "&", "?", "@", "://", `:\/\/`, "https", "/", "\u200b", "\u212a", "\u017f",
		"-----BEGIN PRIVATE KEY-----", "-----BEGIN PGP PRIVATE KEY BLOCK-----", "-----END PRIVATE KEY-----",
		"AKIA" + "ABCDEFGHIJKLMNOP", "ASIA" + "ABCDEFGHIJKLMNOP", "eyJ" + "abcdefghij.abcdefghij.abcdefghij",
		"ghp_" + "abcdefghijabcdefghij", "ghr_" + "abcdefghijabcdefghij", "github_" + "pat_abcdefghijabcdefghij",
		"xoxb-" + "abcdefghij", "xapp-" + "abcdefghij", "AIza" + "abcdefghijabcdefghijabcdefghijabcde", "ya29." + "abcdefghijabcdefghij",
		"value", "sid=value", "user:value", "example.com", "[REDACTED]", "12345678",
	}
	r := rand.New(rand.NewPCG(1, 2))
	found := 0
	for range 200_000 {
		var b strings.Builder
		for range 1 + r.IntN(7) {
			b.WriteString(pieces[r.IntN(len(pieces))])
		}
		text := b.String()
		if len(find(text)) == 0 {
			continue
		}
		found++
		if !mayHoldSecret(text) {
			t.Fatalf("a secret is skipped in %q", text)
		}
	}
	if found < 10_000 {
		t.Fatalf("only %d texts with a secret, the test proves nothing", found)
	}
	for _, text := range []string{"", "scan finished with 14 findings", "dial tcp 192.0.2.10:5432: connection refused", "the token expired"} {
		if mayHoldSecret(text) {
			t.Errorf("%q needs no search", text)
		}
	}
}
