package safetext

import (
	"strings"
	"testing"
)

// Only a password goes out of a link; every other link stays as it is.
func TestRedactSecrets_OrdinaryLinksStay(t *testing.T) {
	for _, s := range []string{
		"ssh://git@git.example.com/team/app.git",
		"ssh://git@git.example.com:2222/team/app.git",
		"git@git.example.com:team/app.git",
		"git+ssh://git@git.example.com/team/app.git#main",
		"https://user@portal.example.com/x",
		"https://deploy@git.example.com", "https://build-machine-of-the-team@git.example.com", "https://jane.doe%40mail7.example.com@git.example.com",
		"https://shop.region1.example.com@git.example.com/a", "https://git.example.com/a1b2c3d4e5f6a7b8c9d0@v2 a1b2c3d4e5f6a7b8c9d0@example.com",
		"https://portal.example.com:8443/x",
		"https://portal.example.com:8443",
		"https://portal.example.com:8443/users/@me/a@b.example",
		"https://portal.example.com:8443?mail=a@b.example",
		"https://portal.example.com:8443#a@b.example",
		"https://portal.example.com/npm/@scope/pkg@1.2.3",
		"https://portal.example.com/x?mail=a@b.example&at=10:30",
		"mailto:person@example.com", "mailto:a@example.com,b@example.com?subject=x:y",
		"http://[2001:db8::1]/x", "http://[2001:db8::1]:8080/a@b", "ssh://git@[2001:db8::1]:22/app.git",
		"pkg:npm/%40scope/pkg@1.2.3", "docker://registry.example.com:5000/app@sha256:" + strings.Repeat("ab", 32),
		"see https://portal.example.com:8443 or write to person@example.com",
		"at 10:30 person@example.com wrote: https://portal.example.com/x",
		`{"url": "https:\/\/portal.example.com:8443\/a@b"}`,
		"http://host.example:8080", "https://example.com/a:b@c", "ftp://host.example, then person@host.example",
	} {
		if got := RedactSecrets(s); got != s {
			t.Errorf("%q became %q", s, got)
		}
	}
}

// SECURITY: the password in a link is hidden, whatever the link looks like. The
// user name, the host and the path stay.
func TestRedactSecrets_PasswordInALink(t *testing.T) {
	const pw = "first77part"
	for in, want := range map[string]string{
		"https://user:" + pw + "@portal.example.com:8443/a@b":             "https://user:[REDACTED]@portal.example.com:8443/a@b",
		"redis://:" + pw + "@cache.example.com:6379/0":                    "redis://:[REDACTED]@cache.example.com:6379/0",
		"postgres://app:" + pw + "@[2001:db8::1]:5432/db":                 "postgres://app:[REDACTED]@[2001:db8::1]:5432/db",
		"https://user:a@" + pw + "@portal.example.com":                    "https://user:[REDACTED]@portal.example.com",
		"git+https://ci:" + pw + "@git.example.com/app.git":               "git+https://ci:[REDACTED]@git.example.com/app.git",
		`https:\/\/user:` + pw + `@portal.example.com\/x`:                 `https:\/\/user:[REDACTED]@portal.example.com\/x`,
		"https://user:p@" + pw + "@x@portal.example.com":                  "https://user:[REDACTED]@portal.example.com",
		"https://user:pa[" + pw + "]b@portal.example.com":                 "https://user:[REDACTED]@portal.example.com",
		"https://a:" + pw + "@x.example,https://b:" + pw + "@y.example/z": "https://a:[REDACTED]@x.example,https://b:[REDACTED]@y.example/z",
		"<https://user:" + pw + "@portal.example.com>":                    "<https://user:[REDACTED]@portal.example.com>",
		`url = "https://user:` + pw + `@portal.example.com"`:              `url = "https://user:[REDACTED]@portal.example.com"`,
		"https://user:first\u200b77part@portal.example.com":               "https://user:[REDACTED]@portal.example.com",
	} {
		got := RedactSecrets(in)
		if got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
		if again := RedactSecrets(got); again != got {
			t.Errorf("a second pass changes %q to %q", got, again)
		}
	}
}

// Masked text holds no secret: a caller that counts them, or refuses a text for
// one, must not take the placeholder for a value.
func TestFindSecrets_NotThePlaceholder(t *testing.T) {
	for _, s := range []string{
		"Cookie: sid=[REDACTED]\nSet-Cookie: x=[REDACTED]; Path=/",
		"Cookie: a=[REDACTED]; b=[REDACTED]",
		`{"Authorization": "Bearer [REDACTED]"}`, "Authorization: Basic [REDACTED]", "sent Bearer [REDACTED], then stopped",
		"password=[REDACTED] token=[REDACTED] api_key: [REDACTED]", "(password=[REDACTED]).", `{"password": "[REDACTED]"}`, `"{\"password\":\"[REDACTED]\"}"`,
		"https://user:[REDACTED]@portal.example.com/x redis://:[REDACTED]@cache.example.com",
	} {
		if spans := FindSecrets(s); len(spans) != 0 {
			t.Errorf("%q: found %v", s, spans)
		}
		if got := RedactSecrets(s); got != s {
			t.Errorf("%q became %q", s, got)
		}
	}
	// SECURITY: a placeholder in front of a value hides nothing.
	for _, s := range []string{
		"Authorization: Bearer [REDACTED]first77part", "password=[REDACTED]first77part", "password=first77part[REDACTED]", `password="[REDACTED] first77part"`,
		"https://user:[REDACTED]first77part@portal.example.com", "Cookie: sid=[REDACTED]first77part", "Cookie: a=[REDACTED]; b=first77part",
		"https://user:first77part@h.example redis://:second88part@c.example",
	} {
		if got := RedactSecrets(s); strings.Contains(got, "77part") || strings.Contains(got, "88part") {
			t.Errorf("%q became %q", s, got)
		}
	}
}
