package aimask

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/pkg/safetext"
	"github.com/openctemio/openctem/server/pkg/safetext/linksample"
)

// weakValues are values made of words and numbers that answers use too.
var weakValues = map[string]string{
	"word and number":      "password=Production2024",
	"password and number":  "password=Password123",
	"a host in it":         "password=db01.example.com:Kx9vQ2mT",
	"a path in it":         `password="/api/v1/users/Kx9vQ2mT"`,
	"a date in it":         "api_key=2024-12-01-Kx9vQ2mTzz",
	"a long number":        "Cookie: uid=9081726354; n=3",
	"words with a hyphen":  "password=correct-horse-battery-staple",
	"a parameter in it":    "Cookie: session_id=9fK2mQ7xLw04; access_token_x",
	"a name in it":         "client_secret=generic-api-key-9fK2mQ7xLw04",
	"a private key's edge": "-----BEGIN RSA PRIVATE KEY-----\nMIIBVgIBADANBgkqhkiG9w0BAQEFAASC\n-----END RSA PRIVATE KEY-----",
}

func sentTexts(t *testing.T) map[string]string {
	t.Helper()
	out := linksample.Texts()
	raw, err := os.ReadFile("../safetext/testdata/secrets.json")
	if err != nil {
		t.Fatal(err)
	}
	var list []struct{ Name, In string }
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	for _, c := range list {
		out[c.Name] = c.In
	}
	for name, in := range weakValues {
		out[name] = in
	}
	return out
}

// An answer that repeats no value stays as it is, whatever was sent: paths, host
// names, ids of weaknesses, names of parameters and rules, and plain words.
func TestUnmask_OrdinaryAnswersStay(t *testing.T) {
	raw, err := os.ReadFile("testdata/ordinary_answers.txt")
	if err != nil {
		t.Fatal(err)
	}
	answers := strings.Split(strings.TrimSpace(string(raw)), "\n")
	read, changed := 0, 0
	for name, in := range sentTexts(t) {
		m := newMasker(t, RealPolicy(true))
		m.MaskText(in)
		u := m.Unmasker()
		for _, a := range answers {
			read++
			if out, _ := u.Unmask(a); out != a && out != safetext.RedactSecrets(a) {
				changed++
				t.Errorf("%s: %q became %q", name, a, out)
			}
		}
	}
	t.Logf("%d of %d answers changed", changed, read)
}

// The ways a value is written that are found, and what stays beside it.
func TestUnmask_SentValueWrittenAnotherWay(t *testing.T) {
	const value = "Sup3r/Secret+77x"
	for how, c := range map[string][2]string{
		"another case":               {"It is sUP3R/sECRET+77X now.", "It is [REDACTED] now."},
		"a part":                     {"It starts with Sup3r/Se and more.", "It starts with [REDACTED] and more."},
		"in a longer word":           {"xxSup3r/Secret+77xyy", "xx[REDACTED]yy"},
		"codes of a link":            {"q=Sup3r%2FSecret%2B77x&n=1", "q=[REDACTED]&n=1"},
		"codes, twice":               {"q=Sup3r%252FSecret%252B77x&n=1", "q=[REDACTED]&n=1"},
		"codes of JSON":              {`"Sup3r\/Secret\u002b77x"`, `"[REDACTED]"`},
		"codes of HTML":              {"Sup3r&#47;Secret&#x2B;77x", "[REDACTED]"},
		"base64":                     {"U3VwM3IvU2VjcmV0Kzc3eA==", "[REDACTED]=="},
		"base64 behind a name":       {"YWRtaW46U3VwM3IvU2VjcmV0Kzc3eA==", "YWRtaW46[REDACTED]=="},
		"hex":                        {"53757033722f5365637265742b373778", "[REDACTED]"},
		"two lines":                  {"Sup3r/\n  Secret+77x", "[REDACTED]"},
		"a quote mark on each line":  {"> Sup3r/Se\n> cret+77x", "> [REDACTED]"},
		"letter by letter":           {"S u p 3 r / S e c r e t", "[REDACTED]"},
		"with hyphens":               {"S-u-p-3-r-S-e-c-r-e-t", "[REDACTED]"},
		"added up":                   {`"Sup3r/" + "Secret+77x"`, `"[REDACTED]"`},
		"with tags":                  {"Sup3r/<b>Sec</b>ret+77x", "[REDACTED]"},
		"the middle left out":        {"It is Sup3...77x now.", "It is [REDACTED] now."},
		"the middle as stars":        {"It is Su****77x now.", "It is [REDACTED] now."},
		"the end left out":           {"It is Sup3r***.", "It is [REDACTED]***."},
		"characters nobody sees":     {"Sup\u200b3r/Sec\u00adret+77x", "[REDACTED]"},
		"a part, characters between": {"3r / Se cr et + 77", "[REDACTED]"},
	} {
		m := newMasker(t, RealPolicy(true))
		m.MaskText("password=" + value)
		if out, _ := m.Unmasker().Unmask(c[0]); out != c[1] {
			t.Errorf("%s: %q became %q, want %q", how, c[0], out, c[1])
		}
	}
}

// Each cookie of a header is a value of its own, and so is a word of a longer
// value that is no ordinary one.
func TestUnmask_EachValueOfAHeader(t *testing.T) {
	m := newMasker(t, RealPolicy(true))
	m.MaskText("Cookie: pin=48c1; lang=xx77y; note=two w0rds\nCookie: a b; 7k2p")
	u := m.Unmasker()
	for _, v := range []string{"48c1", "xx77y", "w0rds", "7k2p"} {
		if out, _ := u.Unmask("It is " + v + " here."); strings.Contains(out, v) {
			t.Errorf("%q is left in %q", v, out)
		}
	}
}

// A value of one to three characters is removed where it is named and nowhere
// else: "1" stands in every answer.
func TestUnmask_VeryShortValue(t *testing.T) {
	m := newMasker(t, RealPolicy(true))
	m.MaskText("Cookie: sid=1; b=x7")
	u := m.Unmasker()
	for in, want := range map[string]string{
		"sid=1; b='x7'":                     "sid=[REDACTED]; b='[REDACTED]'",
		"HTTP/1.1 answered 1 of 3 requests": "HTTP/1.1 answered 1 of 3 requests",
	} {
		if out, _ := u.Unmask(in); out != want {
			t.Errorf("%q became %q, want %q", in, out, want)
		}
	}
}

// unseen are characters a person does not see, or sees as a gap.
var unseen = map[string]string{
	"zero-width space": "\u200b", "non-joiner": "\u200c", "joiner": "\u200d", "word joiner": "\u2060", "soft hyphen": "\u00ad",
	"byte order mark": "\ufeff", "grapheme joiner": "\u034f", "variation selector": "\ufe0f", "bidi override": "\u202e",
	"bidi isolate": "\u2066", "hangul filler": "\u115f", "half-width filler": "\uffa0", "wide filler": "\u3164", "tag letter": "\U000e0041",
	"vowel separator": "\u180e", "NUL": "\x00", "escape": "\x1b", "delete": "\x7f", "braille blank": "\u2800", "no-break space": "\u00a0",
	"narrow space": "\u202f", "hair space": "\u200a", "invisible times": "\u2062", "three in a row": "\u200b\u2060\u200d",
}

// A value is the same with and without characters nobody sees, in what was sent
// and in what comes back.
func TestUnmask_SentValueWithUnseenCharacters(t *testing.T) {
	forms := func(value, u string) map[string]string {
		l, half, last := strings.Split(value, ""), len(value)/2, len(value)-1
		var some strings.Builder
		for i, c := range l {
			if some.WriteString(c); i%3 == 1 {
				some.WriteString(u)
			}
		}
		return map[string]string{
			"none": value, "between all": strings.Join(l, u), "between some": some.String(), "middle": value[:half] + u + value[half:],
			"front": u + value, "behind": value + u, "both ends": u + value + u,
			"next to ends": value[:1] + u + value[1:last] + u + value[last:], "everywhere": u + strings.Join(l, u) + u,
		}
	}
	type sum struct{ tried, left, most int }
	sums := map[[2]string]*sum{}
	tried, left := 0, 0
	for _, value := range []string{"Sup3r/Secret+77x", "s3ss10nVALUE77", "hunter77", "AKIA" + "Q7XK2MPLZR4T" + "9WVB", "darkblue", "48c1"} {
		for name, u := range unseen {
			for _, in := range forms(value, u) {
				m := newMasker(t, RealPolicy(true))
				m.MaskText(`password="` + in + `" end`)
				unmasker := m.Unmasker()
				for back, answer := range forms(value, u) {
					out, _ := unmasker.Unmask("It is " + answer + " here.")
					out, front := strings.CutPrefix(out, "It is ")
					out, end := strings.CutSuffix(out, " here.")
					if !front || !end {
						t.Errorf("%s, %s, %s: the words around it changed: %q", value, name, back, out)
					}
					n := inOrder(value, strings.ReplaceAll(out, safetext.RedactionPlaceholder, ""))
					s := sums[[2]string{name, back}]
					if s == nil {
						s = &sum{}
						sums[[2]string{name, back}] = s
					}
					s.tried, s.most, tried = s.tried+1, max(s.most, n), tried+1
					if n > 0 {
						s.left, left = s.left+1, left+1
					}
				}
			}
		}
	}
	for _, k := range slices.SortedFunc(maps.Keys(sums), func(a, b [2]string) int { return strings.Compare(a[0]+a[1], b[0]+b[1]) }) {
		s := sums[k]
		t.Logf("GROUP|%s|%s|%d|%d|%d", k[0], k[1], s.tried, s.left, s.most)
		if s.left > 0 {
			t.Errorf("%s, %s: %d of %d keep up to %d characters", k[0], k[1], s.left, s.tried, s.most)
		}
	}
	t.Logf("TOTAL %d of %d left", left, tried)
}

// inOrder is how many characters of value stand in text, in their order.
func inOrder(value, text string) int {
	v := []rune(value)
	row := make([]int, len(v)+1)
	for _, c := range text {
		before := 0
		for i, w := range v {
			old := row[i+1]
			if c == w {
				row[i+1] = before + 1
			} else {
				row[i+1] = max(row[i+1], row[i])
			}
			before = old
		}
	}
	return row[len(v)]
}

// Whatever a model writes is read, and a value it copies is gone.
func FuzzUnmask_Sent(f *testing.F) {
	for _, s := range []string{"%", "%4", "\\u00", "&#x;", "\xff%c3%", "<b", "...", "Sup3...", "a\u200b%E2%82", "&#1114112;\\ud800"} {
		f.Add(s, "Sup3r/Secret+77x")
	}
	f.Fuzz(func(t *testing.T, text, value string) {
		start := time.Now()
		defer func() {
			if took := time.Since(start); took > 3*time.Second {
				t.Errorf("%s for %d and %d bytes", took, len(text), len(value))
			}
		}()
		m, err := New(make([]byte, KeySize), RealPolicy(true))
		if err != nil {
			t.Fatal(err)
		}
		m.sent = secretParts("credential", value)
		out, _ := m.Unmasker().Unmask(text + " " + value + " " + text)
		if r := []rune(safetext.WithoutHidden(value)); len(r) >= 8 && !strings.Contains(text, value) && !plainLink(value) && !strings.Contains(safetext.RedactionPlaceholder, value) &&
			lettersAndDigits(r) && strings.Contains(out, value) {
			t.Errorf("%q is left in %q", value, out)
		}
	})
}

// longParts are repeated to texts that each keep another step of the search busy.
var longParts = map[string]string{
	"gaps": "Sup3... ", "tags": "<b", "codes": "%25", "ids": "CVE-2024-12345 Sup3r/Se ", "letters": "S u p 3 r ", "dots": ". . ",
	"values": "Sup3r/Secret+7x ", "words": "The host db01.example.com answers. ", "one word": "7x", "unseen": "S\u200b",
}

func maskerOfValues(tb testing.TB, n int) *Masker {
	tb.Helper()
	m, err := New(make([]byte, KeySize), RealPolicy(true))
	if err != nil {
		tb.Fatal(err)
	}
	for i := range n {
		m.MaskText("password=v" + strings.Repeat(string(rune('a'+i%26)), i%7) + "Sup3r/Secret+" + strings.Repeat("7x", i%40+1))
	}
	return m
}

// How long the slowest texts take, with many values: go test -bench SentLongAnswer.
func BenchmarkUnmask_SentLongAnswer(b *testing.B) {
	u := maskerOfValues(b, 300).Unmasker()
	for _, name := range slices.Sorted(maps.Keys(longParts)) {
		for _, size := range []int{20000, 260000} {
			text := strings.Repeat(longParts[name], size/len(longParts[name]))
			b.Run(fmt.Sprintf("%s/%d", name, size), func(b *testing.B) {
				for range b.N {
					u.sent.seen = 0
					u.Unmask(text)
				}
			})
		}
	}
}

// The search ends with its time, not after it, and keeps nothing: with the slowest
// text, 20 at once. A machine too slow or too busy to end within two more seconds is
// measured: the rest must be under a tenth of what the whole search takes on it.
func TestUnmask_TheSearchStops(t *testing.T) {
	const stop, late, size, part, tries = 2 * time.Second, 2 * time.Second, 260000, 50, 3
	m := maskerOfValues(t, 300)
	text := strings.Repeat(longParts["gaps"], size/len(longParts["gaps"]))
	for _, at := range []int{1, 20} {
		took, most := time.Duration(0), stop+late
		for range tries {
			if took = readAtOnce(t, m, text, at, stop); took <= most {
				break
			}
			whole := part * readAtOnce(t, m, text[:size/part], at, 0)
			t.Logf("STOP|%d at once|%d ms, the whole search about %d ms", at, took.Milliseconds(), whole.Milliseconds())
			if most = max(stop+late, stop+whole/10); took <= most {
				break
			}
		}
		t.Logf("STOP|%d at once|%d ms", at, took.Milliseconds())
		if took > most {
			t.Errorf("%d at once: ended after %s, not within %s", at, took, most)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	u := m.Unmasker().Until(ctx)
	time.AfterFunc(300*time.Millisecond, cancel)
	start := time.Now()
	u.Unmask(text)
	t.Logf("STOP|canceled after 300 ms|%d ms", time.Since(start).Milliseconds())
}

// readAtOnce has text read by several at once and says how long that took. With a
// stop the search must end unread and hide the text; without one it reads it all.
func readAtOnce(t *testing.T, m *Masker, text string, at int, stop time.Duration) time.Duration {
	t.Helper()
	ready := make([]*Unmasker, at)
	for i := range ready {
		ready[i] = m.Unmasker()
	}
	ctx := t.Context()
	if stop > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, stop)
		defer cancel()
	}
	start := time.Now()
	var all sync.WaitGroup
	for _, u := range ready {
		u.Until(ctx)
		all.Go(func() {
			out, _ := u.Unmask(text)
			if u.Unread() != (stop > 0) || stop > 0 && out != safetext.RedactionPlaceholder {
				t.Errorf("%d at once: unread %v, %d characters", at, u.Unread(), len(out))
			}
		})
	}
	all.Wait()
	return time.Since(start)
}

// TestUnmask_ShortValuesAndOrdinaryWords takes short values from the ordinary
// answers themselves: each word, and words side by side without their gaps.
func TestUnmask_ShortValuesAndOrdinaryWords(t *testing.T) {
	raw, err := os.ReadFile("testdata/ordinary_answers.txt")
	if err != nil {
		t.Fatal(err)
	}
	answers := strings.Split(strings.TrimSpace(string(raw)), "\n")
	wordRE := regexp.MustCompile(`[\pL\pN]+`)
	same, joined := map[string]bool{}, map[string]bool{}
	for _, a := range answers {
		in := wordRE.FindAllStringIndex(a, -1)
		for i := range in {
			value := ""
			for j := i; j < len(in) && j < i+4; j++ {
				if value += a[in[j][0]:in[j][1]]; utf8.RuneCountInString(value) < 3 {
					continue
				}
				if utf8.RuneCountInString(value) > 14 {
					break
				}
				if j == i {
					same[value] = true
				} else {
					joined[value] = true
				}
			}
		}
	}
	for kind, values := range map[string]map[string]bool{"a word": same, "words without their gaps": joined} {
		tried, changed, examples := map[int]int{}, map[int]int{}, map[int][]string{}
		for value := range values {
			m := newMasker(t, RealPolicy(true))
			m.sent = secretParts("credential", value)
			u, n := m.Unmasker(), utf8.RuneCountInString(value)
			tried[n]++
			for _, a := range answers {
				if out, _ := u.Unmask(a); out != a && out != safetext.RedactSecrets(a) {
					changed[n]++
					if len(examples[n]) < 6 {
						examples[n] = append(examples[n], value+" -> "+out)
					}
					break
				}
			}
		}
		for _, n := range slices.Sorted(maps.Keys(tried)) {
			t.Logf("SHORT|%s|%d characters|%d values|%d change an answer|%q", kind, n, tried[n], changed[n], examples[n])
		}
	}
}

// Ids of weaknesses, and names with a version, stay whatever short value was sent.
func TestUnmask_ShortValueInAnId(t *testing.T) {
	const answer = "CVE-2021-44228 and CWE-79 (GHSA-jfh8-c2jp-5v3q) of 2024-12-01 on 10.20.30.40; use TLS 1.3, HTTP/1.1, port 22."
	for _, value := range []string{"2021", "44228", "CVE-2021-44228", "cve202144228", "CWE-79", "cwe79", "jfh8", "2024", "TLS13", "HTTP1", "tls1", "10.20"} {
		m := newMasker(t, RealPolicy(true))
		m.sent = secretParts("credential", value)
		if out, _ := m.Unmasker().Unmask(answer); out != answer {
			t.Errorf("%s: %s", value, out)
		}
	}
}

// Text behind the limit is hidden whole, in one piece or in many.
func TestUnmask_SentAnswerWithoutEnd(t *testing.T) {
	m := newMasker(t, RealPolicy(true))
	m.MaskText("password=Sup3r/Secret+77x")
	u := m.Unmasker()
	if out, _ := u.Unmask(strings.Repeat("word ", maxRead/5+1)); !u.Unread() || out != safetext.RedactionPlaceholder {
		t.Errorf("%d characters were kept", len(out))
	}
	u = m.Unmasker()
	last := ""
	for range maxRead/5000 + 1 {
		last, _ = u.Unmask(strings.Repeat("word ", 1000))
	}
	if !u.Unread() || last != safetext.RedactionPlaceholder {
		t.Errorf("%d characters were kept", len(last))
	}
}

// A value that lies across the limit leaves no first part before it, wherever it
// begins and whatever stands between its letters.
func TestUnmask_SentValueAcrossTheLimit(t *testing.T) {
	const secret, room = "Sup3r/Secret+77x", 400
	m := newMasker(t, RealPolicy(true))
	m.MaskText("password=" + secret)
	spaced := func(gap string) string { return strings.Join(strings.Split(secret, ""), gap) }
	for name, written := range map[string]string{"as it is": secret, "spaces": spaced(" "), "unseen": spaced("\u200b\u200b\u200b"),
		"lines": spaced("\n"), "codes": "%53%75%70%33%72%2F%53%65%63%72%65%74%2B%37%37%78"} {
		for before := room - len(written) - 1; before <= room+1; before++ {
			filler := strings.Repeat("a ", before/2) + strings.Repeat(" ", before%2)
			// In one text, and as the last of two texts of one answer.
			u, two := m.Unmasker(), m.Unmasker()
			u.sent.seen, two.sent.seen = maxRead-room, maxRead-room
			one, _ := u.Unmask(filler + written)
			head, _ := two.Unmask(filler)
			tail, _ := two.Unmask(written)
			for _, out := range []string{one, head + tail} {
				if left := strings.Trim(strings.ReplaceAll(out, safetext.RedactionPlaceholder, ""), "a "); left != "" {
					t.Fatalf("%s, %d before it: %q is left", name, before, left)
				}
			}
			if want := before+len(written) > room; u.Unread() != want || two.Unread() != want {
				t.Fatalf("%s, %d before it: unread %v %v, want %v", name, before, u.Unread(), two.Unread(), want)
			}
		}
	}
}

// Whoever catches a failure in here logs its value: it holds nothing of the text.
func TestUnmask_AFailureQuotesNothing(t *testing.T) {
	m := newMasker(t, RealPolicy(true))
	m.MaskText("password=Sup3r/Secret+77x")
	u := m.Unmasker()
	beforeReading = func() { panic("cannot read Sup3r/Secret+77x") }
	defer func() {
		beforeReading = nil
		if got := recover(); got != "aimask: an answer was not read" {
			t.Errorf("the failure says %q", got)
		}
	}()
	u.Unmask("the value is Sup3r/Secret+77x")
}

func BenchmarkUnmask_Sent(b *testing.B) {
	m, err := New(make([]byte, KeySize), RealPolicy(true))
	if err != nil {
		b.Fatal(err)
	}
	for _, in := range linksample.Texts() {
		m.MaskText(in)
	}
	u := m.Unmasker()
	raw, _ := os.ReadFile("testdata/ordinary_answers.txt")
	answer := string(raw[:min(len(raw), 2000)])
	b.ResetTimer()
	for range b.N {
		u.Unmask(answer)
	}
}

// The values are read once for a question; its answer has a few dozen texts.
func BenchmarkUnmasker_Sent(b *testing.B) {
	m, err := New(make([]byte, KeySize), RealPolicy(true))
	if err != nil {
		b.Fatal(err)
	}
	for _, in := range linksample.Texts() {
		m.MaskText(in)
	}
	b.ResetTimer()
	for range b.N {
		m.Unmasker()
	}
}

// The value inside a longer one is looked for too; one as short as a word is not.
func TestSecretParts_InnerValue(t *testing.T) {
	for value, inner := range map[string]string{
		"${DB_PASSWORD:-Winter-Harbor-77}": "Winter-Harbor-77", "****Winter-Harbor-77": "Winter-Harbor-77",
		"Winter-Harbor-77;Server=db": "Winter-Harbor-77", "****x77": "x77",
		"${NAME:-on}": "", "****ab": "", "test;Server=db": "",
	} {
		parts := secretParts("credential", value)
		if inner != "" && !slices.Contains(parts, inner) {
			t.Errorf("%q: %q is not looked for in %q", value, inner, parts)
		}
		for _, short := range []string{"on", "ab", "test"} {
			if slices.Contains(parts, short) {
				t.Errorf("%q: the word %q is looked for", value, short)
			}
		}
	}
}
