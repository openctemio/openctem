package codesecret

import (
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"
)

// The page masks code once more when it is read. The lines around a leaked
// secret (docs/specs/secret-finding-lines.md) were hidden before they were
// stored: names, public prefixes, hidden blocks and line numbers stay.
func TestMask_KeepsTheLinesOfALeakedSecret(t *testing.T) {
	body := "Q0ZHSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAx"
	for name, text := range map[string]string{
		"key file":     "-----BEGIN RSA PRIVATE KEY-----\n" + body + "\n" + body + "\n-----END RSA PRIVATE KEY-----",
		"environment":  "MODE=fast\nDB_PASSWORD=Tr0ub4dor-and-3\nTOKEN=ghp_" + "9fK2xLq7RzT4mWv8Np3Yb6HcQ1sD5gJ0aBcD\nAWS_ACCESS_KEY_ID=AKIA" + "Q7RZT4MWV8NP3YB6",
		"yaml":         "db:\n  user: app\n  password: \"Tr0ub4dor-and-3\"\n  token: glpat-" + "9fK2xLq7RzT4mWv8Np3Y",
		"address":      "DATABASE_URL=postgres://app:Tr0ub4dor-and-3@db.example.com/app",
		"header":       "curl -H \"Authorization: Bearer 9fK2xLq7RzT4mWv8Np3Yb6HcQ1sD5gJ0aBcD\" https://api.example.com",
		"key in yaml":  "tls:\n  private_key: |\n    -----BEGIN PRIVATE KEY-----\n    " + body + "\n    -----END PRIVATE KEY-----\n  port: 443",
		"hidden line":  "a: 1\npassword: \"" + strings.Repeat("x9Q", 500) + "\"\nb: 2",
		"other prefix": "STRIPE_SECRET=sk_live_" + "9fK2xLq7RzT4mWv8Np3Yb6Hc",
	} {
		for _, file := range []string{"config/app.env", "values.yaml", "src/app.py", "id_rsa", ""} {
			shown := ctis.SecretLines(text)
			if got := Mask(shown, file); got != shown {
				t.Errorf("%s in %q changed:\n%s\n--- was\n%s", name, file, got, shown)
			}
		}
	}
}

// What looks like a hidden key or a public prefix protects nothing else.
func TestMask_ALeakedSecretBesideAMaskIsHidden(t *testing.T) {
	const secret = "Tr0ub4dor-and-3"
	begin, end := "-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----"
	for name, text := range map[string]string{
		"line in the block":   begin + "\n[hidden, 2 lines]\n" + secret + "\n" + end,
		"line before":         begin + "\n" + secret + "\n[hidden, 2 lines]\n" + end,
		"beside the count":    begin + "\n[hidden, 2 lines] " + secret + "\n" + end,
		"beside the begin":    begin + secret + "\n[hidden, 2 lines]\n" + end,
		"after the block":     begin + "\n[hidden, 2 lines]\n" + end + "\npassword: \"" + secret + "\"",
		"before the block":    "password: \"" + secret + "\"\n" + begin + "\n[hidden, 2 lines]\n" + end,
		"key without end":     begin + "\n[hidden, 2 lines]\n" + secret,
		"second key":          begin + "\n[hidden, 2 lines]\n" + end + "\n" + begin + "\n" + secret + "\n" + end,
		"start is not public": "password: " + secret + "********",
		"start after scheme":  "token: Bearer " + secret + "********",
		"start like a name":   "password: $" + secret + "********",
		"quoted":              "password: \"" + secret + "********\"",
	} {
		for _, file := range []string{"config/app.env", "values.yaml", ""} {
			if name == "start like a name" && file == "" {
				continue // outside configuration "$name" reads as a variable, masked or not
			}
			if got := Mask(text, file); strings.Contains(got, secret) {
				t.Errorf("%s in %q shows the secret:\n%s", name, file, got)
			}
		}
	}
}
