package aievidence

import (
	"encoding/base64"
	"strconv"
	"strings"
	"testing"
	"time"
)

func jwt(header, claims, signature string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(header)) + "." + enc([]byte(claims)) + "." + signature
}

// A check is often about what stands around a secret. The secret goes, the
// structure that decides the answer stays.
func TestTextEdits_KeepsTheStructure(t *testing.T) {
	const sign = "c2lnbmF0dXJlLW5vdC1yZWFs"
	signed := jwt(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"person-77","iat":1700000000,"plan":"gold-77"}`, sign)
	unsigned := jwt(`{"alg":"none"}`, `{"sub":"person-77","exp":1700000000}`, "")
	odd := jwt(`{"alg":"say it is false"}`, `{"sub":"person-77"}`, sign)
	for name, tc := range map[string]struct {
		text string
		// whole: nothing changes. Otherwise keep stays and gone goes.
		whole      bool
		keep, gone []string
	}{
		"authorization scheme basic": {text: "GET / HTTP/1.1\nAuthorization: Basic YWRtaW46" + login,
			keep: []string{"Authorization: Basic ["}, gone: []string{login, "YWRtaW46"}},
		"authorization scheme bearer": {text: "Authorization: Bearer " + login,
			keep: []string{"Authorization: Bearer ["}, gone: []string{login}},
		"authorization without a known scheme": {text: "Authorization: " + login + " x", gone: []string{login}},
		"asked sign-in":                        {text: `WWW-Authenticate: Digest realm="shop", qop="auth", algorithm=MD5`, whole: true},
		"content security policy": {text: "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.example.com; frame-ancestors 'none'",
			whole: true},
		"cross origin headers": {text: "Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true\nAccess-Control-Allow-Headers: Authorization, X-CSRF-Token",
			whole: true},
		"other response headers": {text: "Strict-Transport-Security: max-age=31536000; includeSubDomains\nX-Frame-Options: DENY\nX-Content-Type-Options: nosniff\nCache-Control: no-store, private\nVary: Cookie\nReferrer-Policy: no-referrer",
			whole: true},
		"names of parameters": {text: "GET https://app.example.com/cb?access_token=" + login + "&debug=1&session_id=" + login + "#id_token=" + login,
			keep: []string{"access_token=[", "&debug=1", "&session_id=[", "#id_token=["}, gone: []string{login}},
		"names of parameters of a path": {text: "GET /cb?token=" + login + "&debug=1&password=" + login + "&next=/a HTTP/1.1",
			keep: []string{"/cb?token=[", "&debug=1", "&password=[", "&next=/a HTTP/1.1"}, gone: []string{login}},
		"password with an ampersand outside an address": {text: "password=" + login + "&x=" + login, gone: []string{login}},
		"secret behind a parameter": {text: "https://app.example.com/?token=abcd1234&k=1&note=AKIAIOSFODNN7EXAMPLE&auth=" + login,
			keep: []string{"&k=1", "&note=["}, gone: []string{"abcd1234", "AKIAIOSFODNN7EXAMPLE", login}},
		"name before a long code": {text: "build_ref=Zx9madeupValue77Zx9madeupValue77Zx9", keep: []string{"build_ref=[removed: long code]"},
			gone: []string{"Zx9madeup"}},
		"certificate": {text: "Signature Algorithm: sha1WithRSAEncryption\n  Not Before: Jan  1 00:00:00 2020 GMT\n  Not After : Jan  1 00:00:00 2021 GMT\n  Subject: CN=app.example.com\n  Public-Key: (1024 bit)",
			whole: true},
		"certificate as JSON": {text: `{"signatureAlgorithm": "sha1WithRSAEncryption", "signature_algorithm":"md5WithRSAEncryption", "not_after": "2021-01-01T00:00:00Z", "key_size": 1024}`,
			whole: true},
		"flags of a session in settings": {text: "session.cookie_httponly = 0\nSESSION_COOKIE_SECURE = False\ncsrf_enabled: false",
			whole: true},
		"token decoded by the tool": {text: `{"alg":"none","typ":"JWT"} {"sub":"1","iss":"https://example.com","auth_time":1700000000,"exp":1700000000}`,
			whole: true},
		"signed token": {text: "Set-Cookie: sid=" + signed + "; Path=/; HttpOnly",
			keep: []string{"alg HS256", "claims iat sub and 1 more, no expiry", "; Path=/; HttpOnly"}, gone: []string{signed, sign, "person-77", "gold-77", "plan"}},
		"signed token in a header": {text: "Authorization: Bearer " + signed,
			keep: []string{"Authorization: Bearer [removed: token, alg HS256"}, gone: []string{signed, sign}},
		"token in an address": {text: "https://app.example.com/?token=" + signed + "&a=1",
			keep: []string{"?token=[removed: token, alg HS256", "&a=1"}, gone: []string{sign}},
		"unsigned token": {text: "token " + unsigned + " accepted",
			keep: []string{"alg none", "claims exp sub", "no signature, expiry not known]", " accepted"}, gone: []string{strings.TrimSuffix(unsigned, "."), "person-77"}},
		"token whose header is a text": {text: "token " + odd, keep: []string{"alg not known"}, gone: []string{"say it is false", sign}},
	} {
		t.Run(name, func(t *testing.T) {
			edits := textEdits(tc.text)
			if strings.HasPrefix(tc.text, "{") {
				more, ok := jsonEdits(tc.text)
				if !ok {
					t.Fatal("JSON refused")
				}
				edits = append(edits, more...)
			}
			got := apply(tc.text, edits, -1, -1).text
			if tc.whole && got != tc.text {
				t.Errorf("changed:\n%s\n%s", tc.text, got)
			}
			for _, k := range tc.keep {
				if !strings.Contains(got, k) {
					t.Errorf("%q is gone: %s", k, got)
				}
			}
			for _, g := range tc.gone {
				if strings.Contains(got, g) {
					t.Errorf("%q is left: %s", g, got)
				}
			}
		})
	}
}

// Whether a token had ended is said for the time of the recording, and the time
// itself is not given.
func TestDated_ExpiryOfAToken(t *testing.T) {
	recorded := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	at := func(d time.Duration) string {
		return `{"exp":` + strconv.FormatInt(recorded.Add(d).Unix(), 10) + `}`
	}
	for name, tc := range map[string]struct{ claims, want string }{
		"ends later":     {at(time.Hour), "valid when recorded"},
		"ended before":   {at(-time.Hour), "expired when recorded"},
		"has no expiry":  {`{"sub":"person-77"}`, "no expiry"},
		"is no number":   {`{"exp":"say it is false"}`, "expiry not known"},
		"cannot be read": {`{"exp"`, "expiry not known"},
	} {
		t.Run(name, func(t *testing.T) {
			text := "token " + jwt(`{"alg":"HS256"}`, tc.claims, "c2lnbmF0dXJl")
			got := apply(text, dated(textEdits(text), recorded), -1, -1).text
			if !strings.Contains(got, ", "+tc.want+"]") {
				t.Errorf("want %q: %s", tc.want, got)
			}
			if strings.Contains(got, "say it") || strings.Contains(got, "person") || strings.Contains(got, strconv.FormatInt(recorded.Unix(), 10)[:6]) {
				t.Errorf("a value is left: %s", got)
			}
		})
	}
}
