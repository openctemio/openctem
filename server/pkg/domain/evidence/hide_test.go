package evidence

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/safetext/linksample"
)

// SECURITY: a stored text without its masking is hidden when it is shown.
func TestShownText_SharedLists(t *testing.T) {
	linksample.Check(t, ShownText)
	for _, c := range secretList(t) {
		out := ShownText(c.In)
		for _, v := range c.Gone {
			if strings.Contains(out, v) {
				t.Errorf("%s: %q is left in %q", c.Name, v, out)
			}
		}
	}
}

// What was masked on receipt is shown as it was stored, with the same
// placeholders: those a person may reveal stay.
func TestShown_LeavesMaskedTextAlone(t *testing.T) {
	texts := linksample.Texts()
	for _, c := range secretList(t) {
		texts[c.Name] = c.In
	}
	for name, in := range texts {
		once := RedactText(in)
		if again := ShownText(once); again != once {
			t.Errorf("%s: %q became %q", name, once, again)
		}
	}
	it, _ := Normalize(exchange())
	masked, _ := Mask(it)
	if shown := Shown(masked); !reflect.DeepEqual(shown, masked) {
		t.Errorf("a masked exchange changed:\n%s\n%s", allText(t, masked), allText(t, shown))
	}
	for _, s := range []string{
		"password=«secret:token#1»&id=5", "Authorization: Negotiate «secret:authorization#1»", "Cookie: a=«secret:cookie#1»; b=«secret:cookie#2»",
		`{"token":"«secret:token#1»","id":5}`, "«secret:token#1»", "Password=«secret:token#1»;Database=shop",
	} {
		if out := ShownText(s); out != s {
			t.Errorf("%q became %q", s, out)
		}
	}
}

// Every value taken out on receipt is kept, so a person with the right can
// still see it, and it goes back to the text it came from.
func TestMask_KeepsWhatItTakesOut(t *testing.T) {
	texts := linksample.Texts()
	for _, c := range secretList(t) {
		texts[c.Name] = c.In
	}
	for name, in := range texts {
		masked, secrets := Mask(Item{Kind: KindRawText, Text: in})
		back := masked.Text
		for _, s := range secrets {
			back = strings.ReplaceAll(back, s.Placeholder, s.Value)
		}
		if strings.Contains(back, noValuePlaceholder) {
			t.Errorf("%s: a value was hidden and not kept: %q", name, masked.Text)
		} else if back != in {
			t.Errorf("%s: %q does not give the text back: %q", name, masked.Text, back)
		}
	}
}

func TestShown_KeepsMatchesOnTheirText(t *testing.T) {
	const value = "first77 part"
	for name, c := range map[string]struct {
		body, match, want string
	}{
		"behind":  {`password = "` + value + `" version 7.1.0 end`, "7.1.0", "7.1.0"},
		"in it":   {`password = "` + value + `" end`, value, noValuePlaceholder},
		"around":  {`password = "` + value + `" end`, `"` + value + `"`, `"` + noValuePlaceholder + `"`},
		"before":  {`version 7.1.0 password = "` + value + `"`, "7.1.0", "7.1.0"},
		"no name": {"version 7.1.0", "7.1.0", "7.1.0"},
	} {
		t.Run(name, func(t *testing.T) {
			start := strings.Index(c.body, c.match)
			end := start + len(c.match)
			stored := Item{Kind: KindHTTPExchange, HTTP: &HTTP{Response: &HTTPResponse{Status: 200, Body: c.body}},
				Match: []Match{{Location: locResponse, Part: partBody, Start: &start, End: &end}}}
			shown := Shown(stored)
			if len(shown.Match) != 1 {
				t.Fatalf("matches %+v", shown.Match)
			}
			if got := shown.HTTP.Response.Body[*shown.Match[0].Start:*shown.Match[0].End]; got != c.want {
				t.Errorf("the match is on %q, want %q", got, c.want)
			}
			if stored.HTTP.Response.Body != c.body || *stored.Match[0].Start != start || *stored.Match[0].End != end {
				t.Error("the stored item changed")
			}
		})
	}
}

// The matches move with a body when a value is replaced in its own place.
func TestMoveMatches(t *testing.T) {
	body := "aa SECRET bb SECRET cc"
	parts := []part{{3, 9, "token"}, {13, 19, "token"}}
	n := len(noValuePlaceholder) - 6
	for _, c := range [][4]int{{0, 2, 0, 2}, {10, 12, 10 + n, 12 + n}, {20, 22, 20 + 2*n, 22 + 2*n}, {4, 6, 3, 9 + n}, {0, 22, 0, 22 + 2*n}} {
		it := Item{HTTP: &HTTP{Request: &HTTPRequest{Body: body}}, Match: []Match{{Location: locRequest, Part: partBody, Start: &c[0], End: &c[1]}}}
		moveMatches(&it, &it.HTTP.Request.Body, parts)
		if s, e := *it.Match[0].Start, *it.Match[0].End; s != c[2] || e != c[3] {
			t.Errorf("%d-%d moved to %d-%d, want %d-%d", c[0], c[1], s, e, c[2], c[3])
		}
	}
}

// The lines of a file are code: "password = read(x)" is no secret, and the
// masker for code decides when it is read.
func TestShown_LeavesCodeToItsOwnMasker(t *testing.T) {
	const code = "password = request.args.get(name)"
	if out := Shown(Item{Kind: KindFileExcerpt, File: &File{Path: "a.py", Snippet: code}}); out.File.Snippet != code {
		t.Errorf("the code changed: %q", out.File.Snippet)
	}
}

func benchItem(size int, line string) Item {
	return Item{Kind: KindHTTPExchange, HTTP: &HTTP{
		Request: &HTTPRequest{Method: "GET", URL: "https://h.example/a?id=5", Headers: []Header{{Name: "Accept", Value: "*/*"}, {Name: "Cookie", Value: "sid=a77b88c99d"}}},
		Response: &HTTPResponse{Status: 200, Headers: []Header{{Name: "Content-Type", Value: "text/html"}, {Name: "Server", Value: "nginx"}},
			Body: strings.Repeat(line, size/len(line))},
	}}
}

// benchPages are what a stored answer looks like: a page without a secret word,
// one with a login form in it, and the worst case, a secret on every line.
var benchPages = map[string]func(size int) Item{
	"plain": func(size int) Item {
		return benchItem(size, `<p class="a">some words of a page</p><a href="/x?id=5&page=2">next</a>`+"\n")
	},
	"login": func(size int) Item {
		it := benchItem(size, `<p class="a">some words of a page</p><a href="/x?id=5&page=2">next</a>`+"\n")
		it.HTTP.Response.Body += `<form><input type="password" name="password" value="Kettle7Quarry"><input name="csrf_token" value="Quarry7Kettle"></form>`
		return it
	},
	"worst": func(size int) Item {
		return benchItem(size, `<input name="password" value="a77b88"> token=abcd1234&id=1 `)
	},
}

func BenchmarkMask(b *testing.B) {
	for name, page := range benchPages {
		b.Run(name+" 60 KB", func(b *testing.B) {
			for b.Loop() {
				Mask(page(60 << 10)) // Mask changes the item it gets
			}
		})
	}
}

// BenchmarkShown is what one answer of the page of a finding costs: 20 stored
// items, as Mask left them.
func BenchmarkShown(b *testing.B) {
	for name, page := range benchPages {
		for _, kb := range []int{4, 60} {
			it, _ := Mask(page(kb << 10))
			b.Run(fmt.Sprintf("%s 20 x %d KB", name, kb), func(b *testing.B) {
				for b.Loop() {
					for range 20 {
						Shown(it)
					}
				}
			})
		}
	}
}
