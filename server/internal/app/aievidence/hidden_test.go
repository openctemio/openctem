package aievidence

import (
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	evidencedom "github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// asStored is the item as the platform stores it.
func asStored(it *evidencedom.Item) *evidencedom.Item {
	out, _ := evidencedom.Normalize(*it)
	out, _ = evidencedom.Mask(out)
	return &out
}

func inItem(it *evidencedom.Item, value string) bool {
	all := []string{it.Text}
	all = append(all, it.Extracted...)
	if h := it.HTTP; h != nil {
		all = append(all, h.Request.URL, h.Request.Body, h.Response.Body)
		for _, x := range append(h.Request.Headers[:len(h.Request.Headers):len(h.Request.Headers)], h.Response.Headers...) {
			all = append(all, x.Value)
		}
	}
	return strings.Contains(strings.Join(all, "\n"), value)
}

// Scenario 15: a value is known in one place by its name, and stands in another
// without it. None of these values has a form by which it is known.
func TestCompose_ALoginValueWithoutItsName(t *testing.T) {
	const word, code = "hunter2", "a3f19c0be77d42c1"
	for name, c := range map[string]struct {
		value string
		// kept: the stored copy still has it, so this package has to find it.
		kept   bool
		change func(it *evidencedom.Item) (output string)
	}{
		"extracted, from a field of the page": {word, true, func(it *evidencedom.Item) string {
			it.HTTP.Response.Body = `<input name="db_password" value="` + word + `"> hello`
			it.Extracted = []string{word}
			return ""
		}},
		"repeated by the tool": {word, true, func(it *evidencedom.Item) string {
			it.HTTP.Response.Body = `<input name="db_password" value="` + word + `"> hello`
			return `[check] [high] https://a.example.com/x ["` + word + `"]`
		}},
		"a hidden field that comes back in a header": {code, true, func(it *evidencedom.Item) string {
			it.HTTP.Response.Body = `<input name="csrf" value="` + code + `"> hello`
			it.HTTP.Response.Headers = append(it.HTTP.Response.Headers, evidencedom.Header{Name: "X-Trace", Value: "a-" + code})
			return ""
		}},
		"a parameter that comes back in the page": {code, false, func(it *evidencedom.Item) string {
			it.HTTP.Request.URL += "?reset_token=" + code
			it.HTTP.Response.Body = "<p>hello, " + code + "</p>"
			return ""
		}},
		"encoded in the address, plain in the page": {"hunter/2+x", false, func(it *evidencedom.Item) string {
			it.HTTP.Request.URL += "?db_token=hunter%2F2%2Bx"
			it.HTTP.Response.Body = "<p>hello, hunter/2+x</p>"
			return ""
		}},
		"JSON that has no end": {code, true, func(it *evidencedom.Item) string {
			it.HTTP.Response.Headers[1].Value = "application/json"
			it.HTTP.Response.Body = `{"csrf":"` + code + `","a":`
			it.Extracted = []string{code}
			return ""
		}},
		"a sign-in, extracted from its answer": {code, true, func(it *evidencedom.Item) string {
			it.HTTP.Request.Method, it.HTTP.Request.URL, it.HTTP.Request.Body = "POST", "https://a.example.com/login", "user=a&passwd="+word
			it.HTTP.Response.Body = `welcome <a href="/x">` + code + `</a>`
			it.Extracted = []string{code}
			return `[check] [high] https://a.example.com/login ["` + code + `"]`
		}},
		"a sign-in, only the tool repeats it": {code, true, func(it *evidencedom.Item) string {
			it.HTTP.Request.Method, it.HTTP.Request.URL, it.HTTP.Request.Body = "POST", "https://a.example.com/login", "user=a&passwd="+word
			it.HTTP.Response.Body = `welcome <a href="/x">` + code + `</a>`
			return "the answer holds " + code
		}},
		// Taken out of the whole record when it was stored. The output of the tool
		// is stored apart, and knows nothing of it.
		"a cookie that comes back in the page": {code, false, func(it *evidencedom.Item) string {
			it.HTTP.Request.Headers[1].Value = "theme=" + code
			it.HTTP.Response.Body = "<p>hello, " + code + "</p>"
			it.Extracted = []string{code}
			return ""
		}},
		"a cookie, repeated by the tool": {code, false, func(it *evidencedom.Item) string {
			it.HTTP.Request.Headers[1].Value = "theme=" + code
			it.HTTP.Response.Body = "<p>hello, " + code + "</p>"
			return `[check] [high] https://a.example.com/x ["` + code + `"]`
		}},
	} {
		t.Run(name, func(t *testing.T) {
			raw := page("https://a.example.com/x", "")
			raw.HTTP.Request.Headers[1].Value = "a=b"
			output := c.change(raw)
			it := asStored(raw)
			if got := inItem(it, c.value); got != c.kept {
				t.Fatalf("the stored copy has the value: %v, want %v", got, c.kept)
			}
			e := composeSeen(t, finding(t, vulnerability.FindingSourceDAST), evidencedom.ForAI{Items: records(it), Exchanges: 1, Output: output},
				aipolicy.ClassRestricted, nil, false)
			for _, p := range e.Parts {
				if strings.Contains(p.Text, c.value) || strings.Contains(p.Text, word) || strings.Contains(p.Text, "hunter%2F2") {
					t.Errorf("%s keeps the value:\n%s", p.Field, p.Text)
				}
			}
		})
	}
}

// Nothing says what an extracted value is when the body it came from is gone.
func TestCompose_ExtractedOfARemovedText(t *testing.T) {
	f := finding(t, vulnerability.FindingSourceEASM)
	it := page("https://a.example.com/login", "welcome abcdefghijk")
	it.HTTP.Request.Method, it.HTTP.Request.Body = "POST", "passwd=x"
	it.Extracted = []string{"abcdefghijk"}
	e := composeSeen(t, f, evidencedom.ForAI{Items: records(it), Exchanges: 1}, aipolicy.ClassRestricted, nil, false)
	if e.text(outField) != "" || e.reason(outField) != ReasonLogin {
		t.Errorf("sign-in: %+v", e)
	}
	it = page("https://a.example.com/x", "db_password=hunter2-abc end")
	it.Extracted = []string{"hunter2"}
	at, end := 12, 23
	it.Match = []evidencedom.Match{{Location: "response", Part: "body", Start: &at, End: &end}}
	e = composeSeen(t, f, evidencedom.ForAI{Items: records(it), Exchanges: 1}, aipolicy.ClassRestricted, nil, false)
	if e.text(outField) != "" || e.reason(outField) != ReasonMatchRemoved {
		t.Errorf("match removed: %+v", e)
	}
	if ok, _ := e.FalsePositivePossible(f, true); ok {
		t.Error("a false positive is possible")
	}
}

// What is no login value stays, also when it is short or a flag.
func TestCompose_KeepsWhatIsNoLoginValue(t *testing.T) {
	it := page("https://a.example.com/x?token=1&auth=basic&sid=on", `<input name="csrf" value=""> WWW Basic on 1 required`)
	it.HTTP.Request.Headers[1].Value = "a=b"
	it.HTTP.Response.Headers = append(it.HTTP.Response.Headers,
		evidencedom.Header{Name: "Set-Cookie", Value: "sid=q0-w1-e2; Max-Age=3600; Domain=example.com"}, evidencedom.Header{Name: "WWW-Authenticate", Value: "Basic"},
		evidencedom.Header{Name: "Cache-Control", Value: "max-age=3600"})
	it.Extracted = []string{"nginx/1.18.0"}
	e := composeSeen(t, finding(t, vulnerability.FindingSourceDAST), evidencedom.ForAI{Items: records(it), Exchanges: 1,
		Output: `[check] [high] https://a.example.com/x ["nginx/1.18.0"]`}, aipolicy.ClassRestricted, nil, false)
	for _, want := range []string{"WWW Basic on 1 required", "max-age=3600", "WWW-Authenticate: Basic"} {
		if !strings.Contains(e.text(respField), want) {
			t.Errorf("the answer lost %q:\n%s", want, e.text(respField))
		}
	}
	if got := e.text(outField); strings.Count(got, "nginx/1.18.0") != 2 || !strings.Contains(got, "https://a.example.com/x") {
		t.Errorf("the output lost something: %s", got)
	}
}

// Scenario 16: a model that sees only the beginning of a long text cannot say
// that the proof is not there.
func TestCompose_CutWithoutAKnownPlace(t *testing.T) {
	long := strings.Repeat("filler ", 4000)
	place := func(it *evidencedom.Item, part, text string) {
		m := evidencedom.Match{Location: "response", Part: part}
		if text != "" {
			start := strings.Index(it.HTTP.Response.Body, text)
			end := start + len(text)
			m.Start, m.End = &start, &end
		}
		it.Match = []evidencedom.Match{m}
	}
	for name, c := range map[string]struct {
		change   func(*evidencedom.Item)
		possible bool
	}{
		"short":                      {func(*evidencedom.Item) {}, true},
		"no place":                   {func(it *evidencedom.Item) { it.HTTP.Response.Body = long + "uid=0(root)" }, false},
		"only the name of the check": {func(it *evidencedom.Item) { it.HTTP.Response.Body = long; place(it, "body", "") }, false},
		"the place": {func(it *evidencedom.Item) {
			it.HTTP.Response.Body = long + "uid=0(root)" + long
			place(it, "body", "uid=0(root)")
		}, true},
		"the place is the status": {func(it *evidencedom.Item) { it.HTTP.Response.Body = long; place(it, "status", "") }, true},
		"an extracted text is found": {func(it *evidencedom.Item) {
			it.HTTP.Response.Body = long + "uid=0(root)"
			it.Extracted = []string{"uid=0(root)"}
		}, true},
		"the store cut it":             {func(it *evidencedom.Item) { it.HTTP.Response.Body = "a page " + storeCut }, false},
		"a long header":                {func(it *evidencedom.Item) { it.HTTP.Response.Headers[0].Value = long[:900] }, false},
		"a long header with the place": {func(it *evidencedom.Item) { it.HTTP.Response.Headers[0].Value = long[:900]; place(it, "header", "") }, false},
		"a long header, the place below": {func(it *evidencedom.Item) {
			it.HTTP.Response.Headers[0].Value = long[:900]
			it.HTTP.Response.Body = "uid=0(root)"
			place(it, "body", "uid=0(root)")
		}, true},
	} {
		f := finding(t, vulnerability.FindingSourceDAST)
		it := page("https://a.example.com/a", "<h1>Admin</h1>")
		c.change(it)
		e := composeSeen(t, f, evidencedom.ForAI{Items: records(it), Exchanges: 1}, aipolicy.ClassRestricted, nil, false)
		possible, _ := e.FalsePositivePossible(f, false)
		if possible != c.possible || !c.possible && e.reason(respField) == "" {
			t.Errorf("%s: possible %v, %v", name, possible, e.Missing)
		}
		if !c.possible && e.reason(respField) == ReasonCut && !strings.Contains(strings.Join(e.Notes(aipolicy.ClassRestricted), "\n"), "not known which") {
			t.Errorf("%s: the model is not told: %q", name, e.Notes(aipolicy.ClassRestricted))
		}
	}

	// Equal long pages are still equal: the hash is of the whole text.
	it := page("https://a.example.com/a", long)
	if e := composeSeen(t, finding(t, vulnerability.FindingSourceDAST), evidencedom.ForAI{Items: records(it), Exchanges: 1}, aipolicy.ClassRestricted, nil, false); e.GroupKey == "" {
		t.Error("no hash")
	}

	for name, c := range map[string]struct {
		rec      evidencedom.ForAI
		possible bool
	}{
		"output":               {evidencedom.ForAI{Output: long}, false},
		"output, a CVE":        {evidencedom.ForAI{Output: long + "CVE-2024-0001" + long}, false},
		"output the store cut": {evidencedom.ForAI{Output: "Port 22" + vulnerability.ScannerOutputTruncationMarker}, false},
		"output, the place": {evidencedom.ForAI{Output: long + "OpenSSH 7.4" + long, Items: records(&evidencedom.Item{Kind: evidencedom.KindRawText,
			Extracted: []string{"OpenSSH 7.4"}})}, true},
		"versions": {evidencedom.ForAI{Package: &evidencedom.PackageFacts{Name: "a", Installed: "3.2.1", Fixed: strings.Fields(strings.Repeat("1.2.3 ", 12))}}, false},
	} {
		f := finding(t, vulnerability.FindingSourceVA)
		if err := f.SetClassification("CVE-2024-0001", nil, "", nil, nil); err != nil {
			t.Fatal(err)
		}
		e := composeSeen(t, f, c.rec, aipolicy.ClassRestricted, nil, false)
		if possible, _ := e.FalsePositivePossible(f, false); possible != c.possible {
			t.Errorf("%s: possible %v, %v", name, possible, e.Missing)
		}
	}
}

// All values are found in one pass as each one is on its own.
func TestFinder_FindsWhatEachValueFinds(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // samples
	text := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = "ab1 "[r.IntN(4)]
		}
		return string(b)
	}
	for range 3000 {
		h := &hidden{values: map[string]bool{}}
		for range 1 + r.IntN(12) {
			h.values[text(fewestBytes+r.IntN(12))] = true
		}
		s := text(r.IntN(80))
		want, got := make([]bool, len(s)), make([]bool, len(s))
		for v := range h.values {
			for i := range s {
				if strings.HasPrefix(s[i:], v) && (len(v) >= 12 || begins(s, i) && ends(s, i+len(v))) {
					for j := range v {
						want[i+j] = true
					}
				}
			}
		}
		for _, e := range h.finder().edits(s) {
			for j := e.start; j < e.end; j++ {
				got[j] = true
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%q of %q: %v, want %v", slices.Collect(maps.Keys(h.values)), s, got, want)
		}
	}
}
