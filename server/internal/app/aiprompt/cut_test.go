package aiprompt

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/safetext"
	"github.com/openctemio/openctem/server/pkg/safetext/linksample"
)

// A secret that lies across the cut has no shape left that the masking after
// the cleaner knows, so no part of it may stay. Up to 30 places of the cut are tried.
func TestClean_NoPartOfASecretAtTheCut(t *testing.T) {
	jwt := "ey" + "JhbGciOiJIUzI1NiJ9." + strings.Repeat("eHl6QUJD", 40) + "." + strings.Repeat("c2lnbmF0", 6)
	for name, tc := range map[string]struct{ before, secret, part string }{
		"github token":  {"token is ", "gh" + "p_" + strings.Repeat("q7Rk", 9), "gh" + "p_q7"},
		"access key":    {"key ", "AKIAIOSFODNN7EXAMPLE", "AKIAIO"},
		"signed token":  {"sent ", jwt, "JhbGci"},
		"password":      {"password: ", "hunter22-secret-value", "hun"},
		"private key":   {"", "-----BEGIN RSA PRIVATE KEY-----\n" + strings.Repeat("MIIabcdefghijklmnop\n", 30) + "-----END RSA PRIVATE KEY-----", "MIIabc"},
		"cookie header": {"", "Cookie: sid=q7RkZz81; theme=dark; other=q7RkZz82", "q7RkZz8"},
		"full width":    {"key ", "\uff21\uff2b\uff29\uff21IOSFODNN7EXAMPLE", "AKIAIO"},
	} {
		for shown := 1; shown < len(tc.secret); shown += 1 + len(tc.secret)/30 {
			lead := strings.Repeat("word ", (maxFieldBytes-shown-len(tc.before)-1)/5)
			lead += strings.Repeat("x", maxFieldBytes-shown-len(tc.before)-1-len(lead)) + "\n"
			got := Clean(lead + tc.before + tc.secret + strings.Repeat("\nmore words", 6000)).Text
			if kept := safetext.RedactSecrets(got); strings.Contains(kept, tc.part) {
				t.Fatalf("%s, cut after %d bytes of it: ends %q", name, shown, kept[len(kept)-90:])
			}
		}
	}
}

// The same with a link beside, around or inside the secret.
func TestClean_NoPartOfASecretBesideALinkAtTheCut(t *testing.T) {
	for name, text := range linksample.Texts() {
		for shown := 1; shown < len(text); shown += 1 + len(text)/30 {
			lead := strings.Repeat("word ", (maxFieldBytes-shown-1)/5)
			lead += strings.Repeat("x", maxFieldBytes-shown-1-len(lead)) + "\n"
			kept := safetext.RedactSecrets(Clean(lead + text + strings.Repeat("\nmore words", 100)).Text)
			for _, part := range []string{"first7", "last88", "MADEUP"} {
				if strings.Contains(kept, part) {
					t.Errorf("%s, cut after %d bytes of it: ends %q", name, shown, kept[max(0, len(kept)-160):])
				}
			}
		}
	}
}

func TestCleanStored_NoPartOfASecretAtTheCut(t *testing.T) {
	const value = "q7RkZz81LmN4pQs6"
	for name, before := range map[string]string{
		"plain name": `password = "`,
		// The mask of the store does not know this name; it is known once the
		// hidden character is gone.
		"hidden character in the name": "pass\u200bword = \"",
	} {
		for shown := 1; shown <= len(value); shown++ {
			width := len(before) - strings.Count(before, "\u200b")*len("\u200b")
			lead := strings.Repeat("x = 1\n", maxCodeBytes/6-10)
			lead += strings.Repeat("#", maxCodeBytes-shown-width-len(lead)-1) + "\n"
			// The mask itself shows the first four characters of a long value.
			got := CleanStored(lead+before+value+"\"\n"+strings.Repeat("y = 2\n", 50), "app.py").Text
			if strings.Contains(got, value[:5]) || strings.Contains(got, "\""+value[:shown]+"\n") {
				t.Fatalf("%s, cut after %d bytes of it: ends %q", name, shown, got[len(got)-90:])
			}
		}
	}
}

// The cut costs a few words, not the text.
func TestClean_TheCutKeepsTheText(t *testing.T) {
	got := Clean(strings.Repeat("ordinary words ", 5000)).Text
	if len(got) < maxFieldBytes-30 || !strings.HasSuffix(got, "words \n[TRUNCATED]") && !strings.HasSuffix(got, "ordinary\n[TRUNCATED]") &&
		!strings.HasSuffix(got, "ordinary \n[TRUNCATED]") && !strings.HasSuffix(got, "words\n[TRUNCATED]") {
		t.Errorf("%d bytes, ends %q", len(got), got[len(got)-40:])
	}
}

// A letter that becomes an ordinary one does not run into a credential beside it.
func TestClean_LettersBesideACredential(t *testing.T) {
	key := "AKIA" + "MADEUPSAMPLE" + "7777"
	for _, in := range []string{key + "\uff4dore", "wor\uff44" + key, key + "\ufb01", key + "\u00bd", "\uff58password=MADEUPSAMPLE", "AKIA\uff2dADEUPSAMPLE7777\uff4dore"} {
		if out := safetext.RedactSecrets(Clean("see " + in + " end").Text); strings.Contains(out, "ADEUPSAMPLE") {
			t.Errorf("%q: left in %q", in, out)
		}
	}
	if got := Clean("\uff49gnore, p\u0430ypal, \uff8a\uff9f, 1\u00bd").Text; got != "ignore, paypal, \u30d1, 11\u20442" {
		t.Errorf("got %q", got)
	}
}
