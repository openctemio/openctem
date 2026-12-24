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
// scheme, the user name and the host stay so the text still says where.
func TestRedactSecrets_URLPassword(t *testing.T) {
	cases := []struct {
		name, in string
		gone     []string // must not survive
		kept     []string // must survive
	}{
		{"user and password", "postgres://admin:Sup3rSecretPw@db.internal:5432/app", []string{"Sup3rSecretPw"}, []string{"postgres://admin:", "@db.internal:5432/app"}},
		{"empty user (redis)", "redis://:secretvalue@cache.internal:6379/0", []string{"secretvalue"}, []string{"redis://:", "@cache.internal:6379/0"}},
		{"@ in the password", "https://bob:p@ssw0rd@host.example/x", []string{"p@ss", "ssw0rd"}, []string{"https://bob:", "@host.example/x"}},
		{"several @ in the password", "https://bob:a@b@c@host.example", []string{"a@b", "b@c"}, []string{"https://bob:", "@host.example"}},
		{"brackets in the password", "https://bob:pa[ss]word1@host.example", []string{"pa[ss]", "word1"}, []string{"@host.example"}},
		{"two URLs on one line", "a https://u:one1one@h1.example b https://v:two2two@h2.example c", []string{"one1one", "two2two"}, []string{"@h1.example", "@h2.example", " b ", " c"}},
		{"two URLs, no space between", "https://u:one1one@h1.example,https://v:two2two@h2.example", []string{"one1one", "two2two"}, []string{"@h1.example", "@h2.example"}},
		{"in quotes", `url = "https://svc:q-pass-9@api.example/v1"`, []string{"q-pass-9"}, []string{`"https://svc:`, `@api.example/v1"`}},
		{"in angle brackets", "<https://svc:ang-pass@api.example>", []string{"ang-pass"}, []string{"@api.example>"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := RedactSecrets(c.in)
			for _, g := range c.gone {
				if strings.Contains(got, g) {
					t.Fatalf("%q survived: %s", g, got)
				}
			}
			for _, k := range c.kept {
				if !strings.Contains(got, k) {
					t.Fatalf("%q was removed: %s", k, got)
				}
			}
			if again := RedactSecrets(got); again != got {
				t.Fatalf("a second pass changed it: %s -> %s", got, again)
			}
			if spans := FindSecrets(got); len(spans) != 0 {
				t.Fatalf("masked text still reports %+v: %s", spans, got)
			}
		})
	}
}

// Text without a password is not changed: a host and port, a user without a
// password, a plain URL, an address after a path.
func TestRedactSecrets_URLWithoutPasswordUnchanged(t *testing.T) {
	for _, in := range []string{
		"see https://example.test/docs and mailto:a@b.test",
		"http://host.example:8080/path",
		"http://host.example:8080",
		"ssh://deploy@host.example:22/repo",
		"https://example.test/a:b@c",
		"ftp://host.example, then user@host.example",
	} {
		if got := RedactSecrets(in); got != in {
			t.Errorf("RedactSecrets(%q) = %q", in, got)
		}
	}
}

// A password with a "/" is not recognised: the URL ends at the slash, so
// "https://bob:pa/ss@host" reads as a host "bob" with port "pa". Nothing of it
// is masked and the whole password stays readable. This is the known limit of
// recognising a password by shape; the assignment and token rules still apply.
func TestRedactSecrets_URLPasswordWithSlashIsNotRecognised(t *testing.T) {
	in := "https://bob:pa/ss@host.example"
	if got := RedactSecrets(in); got != in {
		t.Fatalf("limit changed: %q", got)
	}
}

// Masked text reports no span: callers refuse a value when FindSecrets finds
// anything, and text the platform already masked must pass.
func TestFindSecrets_MaskedTextReportsNothing(t *testing.T) {
	for _, in := range []string{
		"Cookie: sid=abc123def456\nSet-Cookie: x=yyyyyyyy; Path=/",
		`{"Authorization": "Bearer abcdefgh12345678"}`,
		"password=hunter2hunter token=abcdef123456 api_key: k3yv4lu3xyz",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEabc\n-----END RSA PRIVATE KEY-----",
		"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 and AKIAABCDEFGHIJKLMNOP",
		"https://u:Sup3rSecretPw@h.example redis://:zz-secret@c.example",
	} {
		masked := RedactSecrets(in)
		if spans := FindSecrets(masked); len(spans) != 0 {
			t.Errorf("masked %q still reports %+v", masked, spans)
		}
		if again := RedactSecrets(masked); again != masked {
			t.Errorf("a second pass changed %q -> %q", masked, again)
		}
		if len(FindSecrets(in)) == 0 {
			t.Errorf("unmasked %q reports nothing", in)
		}
	}
}
