package safetext

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

// genPEMKey returns a freshly generated RSA private key in PEM form, so the
// tests use a real key shape without a committed key.
func genPEMKey(t testing.TB) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // test-only key shape
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
}

// assertNoKeyLine fails when any base64 body line of the PEM key appears in out.
func assertNoKeyLine(t testing.TB, key, out string) {
	t.Helper()
	for _, line := range strings.Split(key, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-----") {
			continue
		}
		if strings.Contains(out, line) {
			t.Fatalf("a private key line survived redaction: %q\nout:\n%s", line, out)
		}
	}
	if strings.Contains(out, "PRIVATE KEY-----") {
		t.Fatalf("a private key header or footer survived:\n%s", out)
	}
}

func TestRedactSecrets_PEMBlockRemovedWhole(t *testing.T) {
	key := genPEMKey(t)
	out := RedactSecrets("config file:\n" + key + "\nend of file")
	assertNoKeyLine(t, key, out)
	if !strings.Contains(out, "config file:") || !strings.Contains(out, "end of file") {
		t.Fatalf("surrounding text lost: %q", out)
	}
}

func TestRedactSecrets_TruncatedPEMBody(t *testing.T) {
	key := genPEMKey(t)
	lines := strings.Split(strings.TrimSpace(key), "\n")
	truncated := strings.Join(lines[:len(lines)/2], "\n") // no footer
	assertNoKeyLine(t, truncated, RedactSecrets("leaked: "+truncated))
}

func TestRedactSecrets_ECAndPKCS8Keys(t *testing.T) {
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(ek)
	if err != nil {
		t.Fatal(err)
	}
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	assertNoKeyLine(t, key, RedactSecrets(key))
}

func TestRedactSecrets_Shapes(t *testing.T) {
	cases := []struct{ in, secret, keep string }{
		{"key AKIAIOSFODNN7EXAMPLE here", "AKIAIOSFODNN7EXAMPLE", "here"},
		{"temp key ASIAIOSFODNN7EXAMPLE here", "ASIAIOSFODNN7EXAMPLE", "here"},
		{"jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36P here", "SflKxwRJSMeKKF2QT4fwpMeJf36P", "here"},
		{"gh ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 x", "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", "x"},
		{"pat github_pat_11ABCDEFG0123456789_abcdefghijklmnop x", "github_pat_11ABCDEFG0123456789_abcdefghijklmnop", "x"},
		{"slack xoxb-1234567890-abcdefghijkl x", "xoxb-1234567890-abcdefghijkl", "x"},
		{"google AIzaSyA1234567890abcdefghijklmnopqrstuv x", "AIzaSyA1234567890abcdefghijklmnopqrstuv", "x"},
		{"Authorization: Bearer abcdef0123456789abcdef x", "abcdef0123456789abcdef", "x"},
		{"password: hunter2supersecret", "hunter2supersecret", "password: [REDACTED]"},
		{"api_key=abcdef1234567890xyz", "abcdef1234567890xyz", "api_key=[REDACTED]"},
		{`db.password = "hunter2supersecret"`, "hunter2supersecret", "password"},
	}
	for _, c := range cases {
		got := RedactSecrets(c.in)
		if strings.Contains(got, c.secret) {
			t.Errorf("RedactSecrets(%q) kept the secret: %q", c.in, got)
		}
		if !strings.Contains(got, c.keep) {
			t.Errorf("RedactSecrets(%q) = %q, want %q kept", c.in, got, c.keep)
		}
	}
}

func TestRedactSecrets_BenignTextUntouched(t *testing.T) {
	for _, in := range []string{"", "This is a SQL injection in the login form.", "Upgrade django to 4.2.30 and redeploy."} {
		if got := RedactSecrets(in); got != in {
			t.Errorf("RedactSecrets(%q) = %q", in, got)
		}
	}
}

func TestRedactSecrets_CookieHeaders(t *testing.T) {
	got := RedactSecrets("Cookie: a=1; b=2\nSet-Cookie: sid=SECRETSID; Path=/\nX-Cookie-Note: keep")
	if strings.Contains(got, "SECRETSID") || strings.Contains(got, "a=1") {
		t.Fatalf("cookie value survived: %s", got)
	}
	if !strings.Contains(got, "X-Cookie-Note: keep") {
		t.Fatalf("unrelated header changed: %s", got)
	}
}

// Scanner output carries credentials in JSON bodies, query strings and the
// verbose transcript of an HTTP client; each is masked, and a second pass
// changes nothing (stored rows are masked again on read).
func TestRedactSecrets_HTTPTranscriptShapes(t *testing.T) {
	cases := map[string]string{
		`{"password":"hunter2hunter","api_key": "k3yv4lu3xyz"}`:                   "hunter2hunter|k3yv4lu3xyz",
		`{"access_token":"opaqueTOKEN123456","refresh_token":"REFRESHabc123456"}`: "opaqueTOKEN123456|REFRESHabc123456",
		`GET /cb?access_token=opaqueTOKEN123456&x=1`:                              "opaqueTOKEN123456",
		"> Cookie: sid=CURLSESSION1\n< Set-Cookie: sid=CURLSESSION2; HttpOnly":    "CURLSESSION1|CURLSESSION2",
		`{"Cookie": "sid=JSONSESSION3"}`:                                          "JSONSESSION3",
		`{"Authorization": "Basic dXNlcjpwYXNzd29yZA=="}`:                         "dXNlcjpwYXNzd29yZA",
		"Authorization: Negotiate YIIGhgYGKwYBBQUCoIIGejCCBnag":                   "YIIGhgYGKwYBBQUCoIIGejCCBnag",
		"Proxy-Authorization: NTLM TlRMTVNTUAABAAAAB4IIog==":                      "TlRMTVNTUAABAAAAB4IIog",
	}
	for in, leaks := range cases {
		got := RedactSecrets(in)
		for _, leak := range strings.Split(leaks, "|") {
			if strings.Contains(got, leak) {
				t.Errorf("%q survived in %q", leak, got)
			}
		}
		if again := RedactSecrets(got); again != got {
			t.Errorf("not idempotent: %q -> %q", got, again)
		}
	}
	if got := RedactSecrets("Authorization: Negotiate YIIGhgYGKwYBBQUCoIIGejCCBnag"); got != "Authorization: Negotiate "+RedactionPlaceholder {
		t.Errorf("scheme must stay: %q", got)
	}
}

func TestFindSecrets_MatchesRedactSecrets(t *testing.T) {
	in := "key AKIAABCDEFGHIJKLMNOP and password=hunter22x\nCookie: sid=abc123; path=/\nAuthorization: Bearer abcdefghijkl"
	spans := FindSecrets(in)
	kinds := map[string]string{}
	for _, s := range spans {
		kinds[in[s.Start:s.End]] = s.Kind
	}
	if kinds["AKIAABCDEFGHIJKLMNOP"] != "aws_access_key" {
		t.Fatalf("aws key not found: %v", kinds)
	}
	if kinds["hunter22x"] != "credential" {
		t.Fatalf("assignment value not found: %v", kinds)
	}
	if kinds["sid=abc123; path=/"] != "cookie" {
		t.Fatalf("cookie value not found: %v", kinds)
	}
	if kinds["abcdefghijkl"] != "authorization" {
		t.Fatalf("bearer value not found: %v", kinds)
	}
	if FindSecrets("") != nil {
		t.Fatal("empty text has no spans")
	}
}

// A password inside a URL (user:password@host) is secret material too; the
// user name and the host stay so the text still says where.
func TestRedactSecrets_URLPassword(t *testing.T) {
	in := "Connects with postgres://admin:Sup3rSecretPw@db.internal:5432/app and https://svc:t0pS3cret@api.example.test/v1"
	got := RedactSecrets(in)
	for _, leaked := range []string{"Sup3rSecretPw", "t0pS3cret"} {
		if strings.Contains(got, leaked) {
			t.Fatalf("URL password %q survived: %s", leaked, got)
		}
	}
	for _, kept := range []string{"postgres://admin:", "@db.internal:5432/app", "https://svc:", "@api.example.test/v1"} {
		if !strings.Contains(got, kept) {
			t.Fatalf("%q was removed: %s", kept, got)
		}
	}
	if again := RedactSecrets(got); again != got {
		t.Fatalf("a second pass changed it: %s", again)
	}
	if RedactSecrets("see https://example.test/docs and mailto:a@b.test") != "see https://example.test/docs and mailto:a@b.test" {
		t.Fatal("a URL without a password was changed")
	}
}
