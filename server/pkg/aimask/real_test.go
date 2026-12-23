package aimask

import (
	"strings"
	"testing"
)

const realKey = "-----BEGIN PRIVATE KEY-----\nMIIBVgIBADANBgkqhkiG9w0BAQEFAASCAUAwggE8AgEA\nq7BFUpkGp3+LQmlQYx2BBQ==\n-----END PRIVATE KEY-----"

const realText = "db01.payroll.example.com (10.1.2.3) owner ops@example.org, ticket SEC-142, " +
	"see https://portal.example.net/users/123456/edit?id=99"

var realSecrets = map[string]string{
	"assignment":         "password=Sup3rSecret! in the config",
	"private key":        "key:\n" + realKey + "\nend",
	"url password":       "https://svc:Pa55phrase@portal.example.net/x",
	"secret query value": "https://portal.example.net/x?access_token=tok8123456&id=7",
	"bearer":             "Authorization: Bearer abcdef0123456789",
	"cookie":             "Cookie: sid=0f9e8d7c6b; theme=dark",
}

var realSecretValues = []string{"Sup3rSecret!", "MIIBVgIBADANBgkqhkiG9w0BAQEFAASCAUAwggE8AgEA", "Pa55phrase", "tok8123456", "abcdef0123456789", "0f9e8d7c6b"}

// docs/specs/ai-masking-per-connection.md, R5, R6: real data goes out as it
// is, restricted text included, and every kind of secret stays masked.
func TestReal_NamesReadableSecretsMasked(t *testing.T) {
	m := newMasker(t, RealPolicy(false))
	m.Seed(ClassHost, "db01.payroll.example.com")
	m.Seed(ClassOrg, "Globex Payroll")
	for name, mask := range map[string]func(string) string{"MaskText": m.MaskText, "MaskStrict": m.MaskStrict} {
		in := realText + " at Globex Payroll"
		if out := mask(in); out != in {
			t.Errorf("%s changed real data:\n in: %s\nout: %s", name, in, out)
		}
		for kind, text := range realSecrets {
			out := mask(text)
			if !strings.Contains(out, "SECRET_") {
				t.Errorf("%s, %s: no placeholder in %q", name, kind, out)
			}
			for _, v := range realSecretValues {
				if strings.Contains(out, v) {
					t.Errorf("%s, %s: secret value left in %q", name, kind, out)
				}
			}
		}
	}
}

// R6, second choice, and R11: secret values are sent, and none of them comes
// back out of the unmasker, alone, in a sentence or in part.
func TestReal_SecretsSentAndRemovedFromOutput(t *testing.T) {
	m := newMasker(t, RealPolicy(true))
	for kind, text := range realSecrets {
		if out := m.MaskText(text); out != text {
			t.Errorf("%s: %q was changed to %q", kind, text, out)
		}
	}
	u := m.Unmasker()
	for _, v := range realSecretValues {
		for _, answer := range []string{v, "The value " + v + " is weak.", "\"" + v + "\"", "x=" + v + ";"} {
			out, _ := u.Unmask(answer)
			if strings.Contains(out, v) {
				t.Errorf("secret %q came back in %q", v, out)
			}
		}
	}
	if out, _ := u.Unmask(realKey); strings.Contains(out, "q7BFUpkGp3") {
		t.Errorf("a line of the private key came back: %q", out)
	}
	if out, _ := u.Unmask("Rotate the password on db01."); out != "Rotate the password on db01." {
		t.Errorf("ordinary text changed: %q", out)
	}
	// Nothing that is stored holds a secret.
	snap := m.Snapshot()
	for _, v := range snap.Tokens {
		for _, s := range realSecretValues {
			if strings.Contains(v, s) {
				t.Errorf("the stored mapping holds a secret: %q", v)
			}
		}
	}
}

// A short secret is removed as a word, not inside other words.
func TestReal_ShortSecretRemovedAsAWord(t *testing.T) {
	m := newMasker(t, RealPolicy(true))
	m.MaskText("password=root")
	out, _ := m.Unmasker().Unmask("Login root works; the chroot is fine.")
	if strings.Contains(out, "Login root") || !strings.Contains(out, "chroot") {
		t.Errorf("got %q", out)
	}
}

// R12: text shaped like a placeholder is escaped in every setting and comes
// back as the text it was.
func TestReal_ForgedPlaceholderEscaped(t *testing.T) {
	for _, secrets := range []bool{false, true} {
		m := newMasker(t, RealPolicy(secrets))
		in := "marker SECRET_1 and DOMAIN_ABC2DE"
		out := m.MaskText(in)
		if strings.Contains(out, "SECRET_1") || strings.Contains(out, "DOMAIN_ABC2DE") {
			t.Errorf("secrets=%v: forged placeholder reached the model: %q", secrets, out)
		}
		if back, unknown := m.Unmasker().Unmask(out); back != in || len(unknown) != 0 {
			t.Errorf("secrets=%v: round trip %q %v", secrets, back, unknown)
		}
	}
}

// The assistant and the preview never carry a secret, whatever is allowed.
func TestReal_SecretsMaskedWhateverIsAllowed(t *testing.T) {
	m := newMasker(t, RealPolicy(true).SecretsMasked())
	if out := m.MaskText("password=Sup3rSecret! on db01.example.com"); strings.Contains(out, "Sup3rSecret!") || !strings.Contains(out, "db01.example.com") {
		t.Errorf("got %q, want the host and no secret", out)
	}
}
