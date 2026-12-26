package safetext

import (
	"encoding/json"
	"math/rand/v2"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// secretCase is one entry of testdata/secrets.json, the one list of what is a
// secret and what is not. It runs through RedactSecrets and FindSecrets here
// and through the AI masker in pkg/aimask. The values are made up; the key ids are
// written with an escape, so that the file holds nothing shaped like a key.
type secretCase struct {
	Name string   `json:"name"`
	In   string   `json:"in"`
	Gone []string `json:"gone"` // must not be left
	Keep []string `json:"keep"` // must stay as written
	Same bool     `json:"same"` // no secret: the text does not change
}

func secretCases(t *testing.T) []secretCase {
	t.Helper()
	raw, err := os.ReadFile("testdata/secrets.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []secretCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("no cases")
	}
	return cases
}

func (c secretCase) check(t *testing.T, out string) {
	t.Helper()
	if c.Same && out != c.In {
		t.Errorf("text without a secret changed:\n in: %q\nout: %q", c.In, out)
	}
	for _, v := range c.Gone {
		if strings.Contains(out, v) || strings.Contains(Clean(out), v) {
			t.Errorf("%q left in %q", v, out)
		}
	}
	for _, v := range c.Keep {
		if !strings.Contains(out, v) {
			t.Errorf("%q lost in %q", v, out)
		}
	}
}

func TestSecretList_RedactSecrets(t *testing.T) {
	for _, c := range secretCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			out := RedactSecrets(c.In)
			c.check(t, out)
			if again := RedactSecrets(out); again != out {
				t.Errorf("a second pass changed it: %q -> %q", out, again)
			}
		})
	}
}

// The positions are those of the original text, on character borders and in
// order, and replacing them gives what RedactSecrets returns.
func TestSecretList_FindSecrets(t *testing.T) {
	for _, c := range secretCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			var b strings.Builder
			pos := 0
			for _, s := range FindSecrets(c.In) {
				if s.Start < pos || s.End <= s.Start || s.End > len(c.In) || s.Kind == "" {
					t.Fatalf("span %+v after %d in %d bytes", s, pos, len(c.In))
				}
				if !utf8.ValidString(c.In[s.Start:s.End]) {
					t.Errorf("span %+v cuts a character", s)
				}
				b.WriteString(c.In[pos:s.Start] + RedactionPlaceholder)
				pos = s.End
			}
			b.WriteString(c.In[pos:])
			c.check(t, b.String())
			if red := RedactSecrets(c.In); red != b.String() {
				t.Errorf("RedactSecrets and FindSecrets differ:\n%q\n%q", red, b.String())
			}
		})
	}
}

// A long text takes time in proportion to its length, whatever it repeats.
func TestSecrets_LongText(t *testing.T) {
	const size = 1 << 20
	for name, part := range map[string]string{
		"prose":              "The cookie of the login page has no Secure attribute. ",
		"cookie names":       "cookie:",
		"cookies":            "Cookie: a=b; ",
		"cookie lines":       "Cookie: sid=abcdefgh; Path=/\n",
		"open quotes":        `Cookie: a="b; `,
		"mixed quotes":       `"cookie: a='b;c="d`,
		"escaped quotes":     `'cookie: a='\`,
		"escaped passwords":  `password="abcd \`,
		"commas":             "cookie: a=b,c,d,",
		"semicolons":         "cookie: ;;;;a;",
		"open password":      `password="a b `,
		"hidden characters":  "a\u200bb pass\u200bword=hunter77 ",
		"blank then cookie":  "        cookie: ",
		"equals after blank": "cookie: a = = = ",
		"open lists":         `password:["a`,
		"nested objects":     `"password":{"a":{`,
		"a name in each":     `"password":{`,
		"blanks and equals":  "password       =       ",
		"long names":         "a_b_c_d_token_",
	} {
		t.Run(name, func(t *testing.T) {
			text := strings.Repeat(part, size/len(part))
			start := time.Now()
			RedactSecrets(text)
			took := time.Since(start)
			t.Logf("1 MB: %s", took)
			if took > 10*time.Second {
				t.Errorf("took %s", took)
			}
		})
	}
}

// Pieces in any order: no panic, spans in order and on character borders, and
// the two functions agree.
func TestSecrets_AnyOrderOfPieces(t *testing.T) {
	pieces := []string{
		"Cookie: ", "Set-Cookie:", "cookie", ":", "=", ";", ",", " ", "\n", "\r\n", `\r\n`, `"`, "'", `\"`, "`", "[", "]", "{", "}", `["`, `{"`, "\\",
		"a=", "sid=abcdef77", "Path=/", "; Path=/x", "Expires=Wed, 21 Oct 2026 07:28:00 GMT", "Secure", "HttpOnly", "Domain=a.example",
		"password", "DB_PASSWORD=", "dbToken", "required", "${DB}", "/run/x", "token: ", "secret=", "hunter77", "two words", "\u200b", "\u00ad", "é", "日本", "\xff", "> ", "(", ").", RedactionPlaceholder,
		"Authorization: Bearer ", "AKIAABCDEFGHIJKLMNOP", "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----",
	}
	rnd := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // repeatable test input
	for range 60000 {
		var in strings.Builder
		for range 1 + rnd.IntN(12) {
			in.WriteString(pieces[rnd.IntN(len(pieces))])
		}
		text := in.String()
		var b strings.Builder
		pos := 0
		for _, s := range FindSecrets(text) {
			if s.Start < pos || s.End <= s.Start || s.End > len(text) || s.Kind == "" {
				t.Fatalf("%q: span %+v after %d", text, s, pos)
			}
			if !utf8.RuneStart(text[s.Start]) || s.End < len(text) && !utf8.RuneStart(text[s.End]) {
				t.Fatalf("%q: span %+v cuts a character", text, s)
			}
			b.WriteString(text[pos:s.Start] + RedactionPlaceholder)
			pos = s.End
		}
		b.WriteString(text[pos:])
		if out := RedactSecrets(text); out != b.String() {
			t.Fatalf("%q: the two functions differ: %q, %q", text, out, b.String())
		}
	}
}
