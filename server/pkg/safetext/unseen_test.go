package safetext_test

import (
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/safetext"
	"github.com/openctemio/openctem/server/pkg/safetext/linksample"
)

// A text is cleaned on its way out. What was a credential before is one after it,
// and the word next to it is not a part of it.
func TestCleanForModel_KeepsACredentialApart(t *testing.T) {
	linksample.CheckUnseen(t, func(s string) string {
		seen, _ := safetext.CleanForModel(s)
		return safetext.RedactSecrets(seen)
	})
	for in, want := range map[string]string{
		"a\u200bb":                "ab",
		"pass\u200bword is wrong": "password is wrong",
		"caf\u00ad\u00e9 \U0001f469\u200d\U0001f4bb": "caf\u00e9 \U0001f469\U0001f4bb",
		"see\u200bpassword=first77part":              "see password=first77part",
		"password=first\u200btoken=second":           "password=firsttoken=second", // one value
		"password=ab\u200btoken=cd":                  "password=abtoken=cd",
	} {
		if got, _ := safetext.CleanForModel(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// Nothing visible is lost or changed, whatever stands where: only a space can be
// added, and a second pass changes nothing.
func TestCleanForModel_OnlyAddsSpaces(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	parts := []string{"\u200b", "\u00ad", "\x00", "\U000e0041", "a", "word", " ", "=", "password=", "token", "AKIA" + "MADEUPSAMPLE" + "7777", "gh" + "p_", "é", "\n", "\"", "Cookie: a=b;", "1"}
	without := func(s string) string {
		return strings.ReplaceAll(strings.NewReplacer("\u200b", "", "\u00ad", "", "\x00", "", "\U000e0041", "").Replace(s), " ", "")
	}
	for range 20000 {
		var b strings.Builder
		for range 1 + r.IntN(12) {
			b.WriteString(parts[r.IntN(len(parts))])
		}
		in := b.String()
		got, _ := safetext.CleanForModel(in)
		if strings.ReplaceAll(got, " ", "") != without(in) {
			t.Fatalf("%q became %q", in, got)
		}
		if again, _ := safetext.CleanForModel(got); again != got {
			t.Fatalf("%q: again %q", got, again)
		}
		for _, s := range safetext.FindSecrets(in) {
			if s.Start < 0 || s.End > len(in) || s.Start >= s.End {
				t.Fatalf("%q: %+v", in, s)
			}
		}
	}
}

func BenchmarkCleanForModel(b *testing.B) {
	line := "GET /admin/config.php?id=17 HTTP/1.1 Host: app.example.com password=first77part and more words\n"
	for name, text := range map[string]string{
		"plain 10 KB":     strings.Repeat(line, 100),
		"unseen 10 KB":    strings.Repeat(line+"a\u200bb", 100),
		"only unseen":     strings.Repeat("a\u200b", 2500),
		"many beginnings": strings.Repeat("gh"+"p_\u200b", 1500),
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				safetext.CleanForModel(text)
			}
		})
	}
}
