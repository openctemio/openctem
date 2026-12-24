package safetext

import (
	"strings"
	"testing"
)

// A character nobody sees inside a credential must not hide it: the text is
// cleaned later, on its way out, and the credential would be whole again.
func TestRedactSecrets_HiddenCharacterInsideACredential(t *testing.T) {
	const tail = "ABCDEFGHIJKLMNOP"
	for name, hidden := range map[string]string{
		"zero-width space": "\u200b", "word joiner": "\u2060", "bidi override": "\u202e", "NUL": "\x00",
	} {
		t.Run(name, func(t *testing.T) {
			out := Clean(RedactSecrets("key AK" + hidden + "IA" + tail + " here"))
			if strings.Contains(out, tail) {
				t.Errorf("the credential is whole again: %q", out)
			}
			if !strings.Contains(out, "here") {
				t.Errorf("text around it lost: %q", out)
			}
		})
	}
	plain := "a\u200bb\r\nc"
	if got := RedactSecrets(plain); got != plain {
		t.Errorf("text without a credential changed: %q", got)
	}
}
