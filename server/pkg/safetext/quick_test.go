package safetext

import (
	"fmt"
	"math/rand/v2"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// findOnWhole is find as the rules read: each on the whole text, and each value
// of a key searched for its end on its own.
func findOnWhole(text string) []SecretSpan {
	var out []SecretSpan
	add := func(matches [][]int, kind string, group int) {
		for _, m := range matches {
			if s, e := m[2*group], m[2*group+1]; s >= 0 && e > s {
				out = append(out, SecretSpan{Start: s, End: e, Kind: kind})
			}
		}
	}
	add(pemBlockRE.FindAllStringSubmatchIndex(text, -1), "private_key", 0)
	blocks := len(out)
	add(pemOpenRE.FindAllStringSubmatchIndex(text, -1), "private_key", 0)
	out = append(out[:blocks:blocks], notStartingIn(out[blocks:], out[:blocks])...)
	cookies, _ := readCookieHeaders(text, cookieHeadRE.FindAllStringSubmatchIndex(text, -1))
	out = append(out, cookies...)
	for _, m := range bearerRE.FindAllStringSubmatchIndex(text, -1) {
		if !strings.Contains(text[m[2]:m[3]], "\n") || !nextLineRE.MatchString(text[m[4]:min(len(text), m[4]+128)]) {
			out = append(out, SecretSpan{Start: m[4], End: m[5], Kind: kindAuthorization})
		}
	}
	var assigned []SecretSpan
	for i := range len(text) {
		if text[i] == ':' || text[i] == '=' {
			assigned = append(assigned, assignedAt(text, i, newReading(text))...)
		}
	}
	out = append(out, notStartingIn(assigned, cookies)...)
	out = append(out, linkSecrets(text, linkUserRE.FindAllStringSubmatchIndex(text, -1))...)
	for i, re := range secretShapes {
		add(re.FindAllStringSubmatchIndex(text, -1), shapeKinds[i], 0)
	}
	return out
}

// whole is FindReceived with findOnWhole.
func whole(text string) []SecretSpan {
	spans := findOnWhole(text)
	if strings.ContainsFunc(text, isHidden) {
		seen, back := withoutHidden(text)
		for _, s := range findOnWhole(seen) {
			spans = append(spans, SecretSpan{Start: back.position(s.Start), End: back.position(s.End-1) + 1, Kind: s.Kind})
		}
	}
	return joinSpans(notHiddenYet(text, spans))
}

// differs says how the finder f reads text in another way than the rules do.
func differs(f *finder, text string) string {
	found, _ := f.find(text)
	if got, want := spansOf(text, found), findOnWhole(text); len(got)+len(want) > 0 && !reflect.DeepEqual(got, want) {
		return fmt.Sprintf("%q\n got: %v\nwant: %v", text, got, want)
	}
	return ""
}

func sameAsWhole(t *testing.T, text string) {
	t.Helper()
	if d := differs(secretFinder, text); d != "" {
		t.Fatal(d)
	}
	if got, want := FindReceived(text), whole(text); len(got)+len(want) > 0 && !reflect.DeepEqual(got, want) {
		t.Fatalf("FindReceived: %q\n got: %v\nwant: %v", text, got, want)
	}
}

// secretPieces are what the random texts are made of: words of the rules,
// what stands between a word and a value, values, and characters that are
// longer or shorter in the other case, or that nobody sees.
var secretPieces = []string{
	"api_key", "ApiKey", "access-key", "secretkey", "client_secret", "PRIVATE_KEY", "access_token", "idToken", "auth_token", "refresh-token",
	"secret", "Password", "passwd", "PWD", "token", "auth", "DB_", "my", "1", "_", "-", "Authorization", "bearer", "BEARER", "basic", "Cookie",
	"Set-Cookie", `\ncookie`, "[", "]", ":", "=", " : ", " = ", `"`, `\"`, "'", " ", "  ", "\t", "\n", "\r\n", "\f", "\v", "\x00", ";", "&", "?", "#", "@", ",", ".", "<", ">", `\`,
	"://", `:\/\/`, ":/", "https", "/", "\u200b", "\u202e", "\u212a", "\u017f", "\u0130", "\u1e9e", "\u023a", "\u00e9", "\u01b0\u1eddi", "\U0001f511", "\xff", "\xc5", "\xe2\x84",
	"-----BEGIN PRIVATE KEY-----", "-----BEGIN PGP PRIVATE KEY BLOCK-----", "-----END PRIVATE KEY-----", "-----BEGIN ",
	"AKIA" + "ABCDEFGHIJKLMNOP", "ASIA" + "ABCDEFGHIJKLMNOP", "AGPA" + "ABCDEFGHIJKLMNOP", "AIDA" + "ABCDEFGHIJKLMNOP", "AROA" + "ABCDEFGHIJKLMNOP",
	"AIPA" + "ABCDEFGHIJKLMNOP", "ANPA" + "ABCDEFGHIJKLMNOP", "ANVA" + "ABCDEFGHIJKLMNOP", "eyJ" + "abcdefghij.abcdefghij.abcdefghij",
	"ghp_" + "abcdefghijabcdefghij", "gho_" + "abcdefghijabcdefghij", "ghu_" + "abcdefghijabcdefghij", "ghs_" + "abcdefghijabcdefghij",
	"ghr_" + "abcdefghijabcdefghij", "github_" + "pat_abcdefghijabcdefghij",
	"xoxb-" + "abcdefghij", "xapp-" + "abcdefghij", "AIza" + "abcdefghijabcdefghijabcdefghijabcde", "ya29." + "abcdefghijabcdefghij",
	"https://user:value@example.com", `https:\/\/user:value@example.com`, "user:value@", "value@", "a1b2c3d4e5f6a7b8c9d0", "x-oauth-basic", ":@", "required", "true", "${DB}", "/run/x", "{", "}", `["`, `{"`, "value", "sid=value", "user:value", "example.com", "[REDACTED]", "12345678", "Path=/", "some words of a page ",
}

// randomTexts is how many random texts are compared; FIND_TEXTS sets more.
func randomTexts() int {
	if n, err := strconv.Atoi(os.Getenv("FIND_TEXTS")); err == nil {
		return n
	}
	return 40_000
}

// randomText joins up to n pieces, some of them in another case or cut.
func randomText(r *rand.Rand, n int) string {
	var b strings.Builder
	for range 1 + r.IntN(n) {
		p := secretPieces[r.IntN(len(secretPieces))]
		switch r.IntN(8) {
		case 0:
			p = strings.ToUpper(p)
		case 1:
			p = strings.ToLower(p)
		case 2:
			p = p[r.IntN(len(p)):]
		case 3:
			p = p[:1+r.IntN(len(p))]
		}
		b.WriteString(p)
	}
	return b.String()
}

// SECURITY: running each rule only around its words finds what the rules find on
// the whole text: the same spans of the same kind.
func TestFind_AsOnTheWholeText(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	withSecret := 0
	for i := range randomTexts() {
		text := randomText(r, 7+i%3*20)
		sameAsWhole(t, text)
		if len(findOnWhole(text)) > 0 {
			withSecret++
		}
	}
	if withSecret < randomTexts()/8 {
		t.Fatalf("only %d texts with a secret, the test proves nothing", withSecret)
	}
	texts := []string{}
	for _, c := range secretCases(t) {
		texts = append(texts, c.In)
	}
	for _, name := range []string{"../aimask/testdata/ordinary_answers.txt", "testdata/secrets.json", "redact_test.go", "quick_test.go"} {
		if raw, err := os.ReadFile(name); err == nil {
			texts = append(texts, string(raw))
			texts = append(texts, strings.Split(string(raw), "\n")...)
		}
	}
	for _, text := range texts {
		sameAsWhole(t, text)
		// The value lies across every place where a rule may begin to read.
		for _, around := range []string{"<%s>", "\u00e9%s\u00e9", "x%sx", "_%s_", "%[1]s,%[1]s", `{"a":"%s"}`} {
			sameAsWhole(t, fmt.Sprintf(around, text))
		}
	}
	for _, c := range secretCases(t) {
		for i := range len(c.In) {
			sameAsWhole(t, c.In[i:])
			sameAsWhole(t, c.In[:i])
		}
	}
}

// SECURITY: the comparison above notices each trigger that is missing.
func TestFind_NoTriggerIsSpare(t *testing.T) {
	for i, r := range secretRules {
		for _, list := range []func(*rule) *[]string{func(r *rule) *[]string { return &r.words }, func(r *rule) *[]string { return &r.starts }} {
			for k, word := range *list(&r) {
				rules := slices.Clone(secretRules)
				l := list(&rules[i])
				*l = slices.Delete(slices.Clone(*l), k, k+1)
				f := newFinder(rules)
				rnd := rand.New(rand.NewPCG(1, 2))
				noticed := false
				for n := 0; n < 200_000 && !noticed; n++ {
					noticed = differs(f, randomText(rnd, 7)) != ""
				}
				if !noticed {
					t.Errorf("%s: nothing notices that %q is missing", r.kind, word)
				}
			}
		}
	}
}

func FuzzFind_AsOnTheWholeText(f *testing.F) {
	r := rand.New(rand.NewPCG(3, 4))
	for range 200 {
		f.Add(randomText(r, 12))
	}
	f.Fuzz(sameAsWhole)
}

// The time grows with the length of a text, whatever is in it.
func TestFindSecrets_TimeGrowsWithLength(t *testing.T) {
	if testing.Short() {
		t.Skip("measures time")
	}
	first := map[string]string{
		"one key, written":     keyStart + `PRIVATE KEY-----\n`,
		"one key, backslashes": keyStart + `PRIVATE KEY-----\n`,
	}
	for name, line := range map[string]string{
		"a secret on every line":  "db token: a77b88c99d and more words\n",
		"no line breaks":          "token=",
		"open quotes":             `password="`,
		"links":                   "https://user:a77b88c99d@h.example/x ",
		"links without a break":   "https://u:p",
		"headers":                 "Cookie: sid=a77b88c99d; theme=dark\n",
		"headers without a break": `\nCookie:`,
		"many marks":              "token=true)))))))))",
		"open lists":              `password:["a`,
		"open lists in lists":     `"token":["`,
		"objects in objects":      `"password":{"a":{`,
		"open keys":               keyStart + "PRIVATE KEY-----\n",
		"open keys, written":      keyStart + `PRIVATE KEY-----\n`,
		"open keys, lines":        keyStart + `RSA PRIVATE KEY-----\nHarbor7Harbor7\nHarbor7","id":7,`,
		"one key, written":        `Harbor7Harbor7\n`,
		"one key, backslashes":    `Harbor7\\\\\\\\`,
		"backslashes":             keyStart + `PRIVATE KEY-----\\\\\\\\`,
	} {
		t.Run(name, func(t *testing.T) {
			took := func(size int) time.Duration {
				text := first[name] + strings.Repeat(line, size/len(line))
				best := time.Hour
				for range 3 {
					start := time.Now()
					FindSecrets(text)
					best = min(best, time.Since(start))
				}
				return best
			}
			small, large := took(256<<10), took(2<<20)
			t.Logf("TIME %-24s 256 KB %v, 2 MB %v, times %.1f", name, small, large, float64(large)/float64(small))
			if large > 24*small && large > 200*time.Millisecond { // 8 times the text; its square is 64
				t.Errorf("256 KB took %v, 2 MB %v", small, large)
			}
		})
	}
}

// Names that stand near and far from one long word: it is not read for each.
func TestFindSecrets_LongWordBehindLists(t *testing.T) {
	if testing.Short() {
		t.Skip("measures time")
	}
	word := strings.Repeat("w", 2<<20)
	for name, part := range map[string]string{
		"one word":          `password:["a,token=x,`,
		"names between":     `password:["a token=x, `,
		"words of a list":   `password:["a" token=x, `,
		"open lists only":   `password:["a`,
		"objects":           `"password":{"a":"b token=x, `,
		"long values":       `password:["a,token=xxxxxxxx,`,
		"a value, no blank": `password="a,token=xxxxxxxx,`,
	} {
		for _, n := range []int{150, maxAgain, maxAgain + 50} {
			text := strings.Repeat(part, n) + word
			start := time.Now()
			FindSecrets(text)
			took := time.Since(start)
			t.Logf("TIME %s, %d: %v", name, n, took)
			if took > time.Second {
				t.Errorf("%s, %d: took %v", name, n, took)
			}
		}
	}
}

// SECURITY: a key block longer than a list is read is hidden whole in it.
// Either key rule alone hides a whole key; a cut one needs the rule for open keys.
func TestRedactSecrets_KeyBlockInsideAList(t *testing.T) {
	line := strings.Repeat("Harbor7", 8)
	for _, nl := range []string{"\n", `\n`, `\\n`, `\r\n`} {
		key := keyStart + "RSA PRIVATE KEY-----" + nl + strings.Repeat(line+nl, 3*maxQuoted/len(line)) + "-----END RSA PRIVATE KEY-----" + nl
		for _, form := range []string{`token:["%s"], "id":7 end`, `"secret":{"pem":"%s","id":7} end`, `["%s"] end`, `{"pem":"%s"} end`} {
			front, back, _ := strings.Cut(form, "%s")
			for name, text := range map[string]string{"whole": front + key + back, "cut": front + key[:2*maxQuoted], "behind many lists": openLists + front + key + back} {
				out := RedactSecrets(text)
				if strings.Contains(out, "Harbor") || strings.Contains(out, "PRIVATE KEY") {
					t.Errorf("%s, %q: a part of the key is left", form, name)
				}
				if name == "whole" && !strings.HasSuffix(out, " end") {
					t.Errorf("%s: the text behind it is hidden", form)
				}
			}
		}
	}
}

// SECURITY: of a key without its footer no line is left, however its line breaks
// are written; the fields behind it stay.
func TestRedactSecrets_CutKey(t *testing.T) {
	const line = "Harbor7Harbor7Harbor7Harbor7Harbor7Harbor7"
	for breaks, nl := range map[string]string{
		"real": "\n", "real, with a return": "\r\n", "written": `\n`, "written, with a return": `\r\n`,
		"JSON inside JSON": `\\n`, "JSON inside JSON, with a return": `\\r\\n`,
	} {
		for _, kind := range []string{"", "RSA ", "EC ", "OPENSSH ", "ENCRYPTED "} {
			head := keyStart + kind + "PRIVATE KEY-----"
			for cut, key := range map[string]string{
				"in a line":               head + nl + line + nl + line + nl + line[:21],
				"behind a line":           head + nl + line + nl + line + nl,
				"in the first line":       head + nl + line[:21],
				"behind the header":       head,
				"behind the first break":  head + nl,
				"with fields of its own":  head + nl + "Proc-Type: 4,ENCRYPTED" + nl + "DEK-Info: AES-128-CBC,0A1B2C" + nl + nl + line + nl + line[:21],
				"longer than a list goes": head + strings.Repeat(nl+line, 2*maxQuoted/len(line)),
			} {
				quote := `"`
				if strings.HasPrefix(nl, `\\`) {
					quote = `\"`
				}
				back := quote + "," + quote + "file" + quote + ":" + quote + "app.pem" + quote + "} and the end"
				in := `{"id":7,` + quote + "pem" + quote + ":" + quote + key + back
				out := RedactSecrets(in)
				if out != in[:len(in)-len(key)-len(back)]+RedactionPlaceholder+back {
					t.Errorf("line breaks %s, %skey cut %s: %.400q", breaks, kind, cut, out)
				}
				if again := RedactSecrets(out); again != out {
					t.Errorf("line breaks %s, %skey cut %s: a second pass changes it", breaks, kind, cut)
				}
			}
		}
		for _, kind := range []string{"PUBLIC KEY", "RSA PUBLIC KEY", "CERTIFICATE", "CERTIFICATE REQUEST"} {
			for _, end := range []string{"", nl + "-----END " + kind + "-----" + nl} {
				in := `{"id":7,"pem":"` + keyStart + kind + "-----" + nl + line + nl + line + end + `","file":"app.pem"}`
				if out := RedactSecrets(in); out != in {
					t.Errorf("line breaks %s: %s changed: %.300q", breaks, kind, out)
				}
			}
		}
	}
}

func BenchmarkRedactSecrets(b *testing.B) {
	page := strings.Repeat(`<p class="a">some words of a page</p><a href="/x?id=5&page=2">next</a>`+"\n", 850)
	form := `<form><input type="password" name="password" value="Kettle7Quarry"><input name="csrf_token" value="Quarry7Kettle"></form>`
	for name, text := range map[string]string{
		"log line":    "scan 7c0e3a52-4f0b-4a53-9d5e-0d6f3c1b2a11 finished with 14 findings",
		"ticket text": strings.Repeat("The page answers without a sign-in. Update the package to 2.4.1 and check the key of the session.\n", 20) + "Example: password=Kettle7Quarry\n",
		"page 60 KB":  page, "login page 60 KB": page + form,
		"login page 60 KB, one line": strings.ReplaceAll(page, "\n", "") + form,
		"1 MB, secret on every line": strings.Repeat("db token: a77b88c99d and more words\n", 1<<20/36),
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				RedactSecrets(text)
			}
		})
	}
}

// openLists is more lists inside a list than the finder reads.
var openLists = strings.Repeat(`password:["a`, 20*maxAgain) + "\n"

// SECURITY: behind so many open lists a secret is hidden all the same, wherever
// it stands, and a second pass changes nothing.
func TestFindSecrets_TooManyOpenLists(t *testing.T) {
	const secret = "Winter-Harbor-77"
	long := strings.Repeat("Harbor", 1000)
	end := "\n" + strings.Repeat("some words of a report. ", 300) + "The end."
	for name, c := range map[string]struct{ in, keep string }{
		"in a list":             {openLists + `token:["` + secret + `"]` + end, end[maxQuoted:]},
		"in an object":          {openLists + `"db_password":{"now":"` + secret + `","old":["` + secret + `"]}` + end, end[maxQuoted:]},
		"in a list, on its own": {openLists + end + `token:["` + secret + `"]` + end, end[maxQuoted:]},
		"beside a name":         {openLists + "PGPASSWORD=" + secret + end, end[maxQuoted:]},
		"in quotes":             {openLists + end + `password="` + secret + ` Harbor"` + end, end},
		"in a link":             {openLists + end + "https://user:" + secret + "@h.example/x" + end, "@h.example/x" + end},
		"cut in a list":         {openLists + `token:["Winter-Harb`, ""},
		"cut in an object":      {openLists + `token:{"now":"Winter-Harb`, ""},
		"longer than is read":   {openLists + `token:["` + long + `"]` + end, end[maxQuoted:]},
		"longer, cut":           {openLists + `token:["` + long, ""},
		"in front of the lists": {`token:["` + secret + `"]` + end + openLists, ""},
		"no secret, words only": {openLists + end, end[maxQuoted:]},
	} {
		out := RedactSecrets(c.in)
		if strings.Contains(out, "Harb") {
			t.Errorf("%s: a part of the secret is left: %.300q", name, out[strings.Index(out, "Harb"):])
		}
		if !strings.HasSuffix(out, c.keep) {
			t.Errorf("%s: ordinary text behind it is hidden", name)
		}
		if again := RedactSecrets(out); again != out {
			t.Errorf("%s: a second pass changes it", name)
		}
	}
	// Just as many lists beside each other are read as ever.
	beside := strings.Repeat(`{"token":["Winter-Harbor-77"],"id":7} `, 20*maxAgain)
	if got, want := RedactSecrets(beside), strings.ReplaceAll(beside, secret, RedactionPlaceholder); got != want {
		t.Errorf("lists beside each other: %.200q", got)
	}
}

// What one call has read counts for that call only.
func TestFindSecrets_CallsAtTheSameTime(t *testing.T) {
	texts := []string{openLists + `token:["Winter-Harbor-77"] end`, `token:["Winter-Harbor-77"],"id":7 end`, "password=Winter-Harbor-77 end"}
	want := make([]string, len(texts))
	for i, text := range texts {
		want[i] = RedactSecrets(text)
	}
	var wg sync.WaitGroup
	for n := range 60 {
		wg.Go(func() {
			if i := n % len(texts); RedactSecrets(texts[i]) != want[i] {
				t.Errorf("text %d is read in another way", i)
			}
		})
	}
	wg.Wait()
}
