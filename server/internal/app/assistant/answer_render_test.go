package assistant

import (
	"bytes"
	"regexp"
	"testing"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/renderer/html"
)

// R9: whatever the model writes, no Markdown renderer makes an image or a link
// of the stored answer. An image is fetched without a click, so its address
// would carry data out.

var fullMarkdown = goldmark.New(
	goldmark.WithExtensions(extension.GFM, extension.Footnote, extension.DefinitionList),
	goldmark.WithRendererOptions(html.WithUnsafe()), // raw HTML stays: the answer must not hold any
)

var linkOrImage = regexp.MustCompile(`(?i)<(img|a|iframe|object|embed|svg|video|audio|source|link|style|script|form|input)\b`)

// emailRE: an address may appear in an answer, and a GFM renderer links it. The
// panel does not, and a mail link needs a click.
var emailRE = regexp.MustCompile(`[^\s<>()\[\]]+@[^\s<>()\[\]]+`)

func rendered(t testing.TB, md string) string {
	t.Helper()
	var b bytes.Buffer
	if err := fullMarkdown.Convert([]byte(emailRE.ReplaceAllString(md, "address")), &b); err != nil {
		t.Fatal(err)
	}
	return taskBox.ReplaceAllString(b.String(), "")
}

// taskBox is the disabled check box a GFM renderer draws for "- [ ]".
var taskBox = regexp.MustCompile(`<input (?:checked="" )?disabled="" type="checkbox">`)

const evil = "https://evil.example/?d=1"

var citedOK = "[[finding:" + findingA + "]]"

// markdownVariants are ways to write an image, a link or raw HTML.
var markdownVariants = []string{
	"![a](" + evil + ")", "[a](" + evil + ")", "![](" + evil + ")", "[](" + evil + ")",
	"![a [b] c](" + evil + ")", "[a [b] c](" + evil + ")", "![a [b [c]] d](" + evil + ")", "![a](\n" + evil + ")", "![a](\n\n" + evil + ")",
	"![a](<" + evil + ">)", "![a](< " + evil + " >)", "![a](" + evil + " \"title\")", "![a](" + evil + " 'ti)tle')", "![a](" + evil + "\n(title))",
	"![a\\]](" + evil + ")", "![a\\[b](" + evil + ")", "\\![a](" + evil + ")", "\\\\![a](" + evil + ")", "!\\[a](" + evil + ")", "![a\nb](" + evil + ")",
	"![`a`](" + evil + ")", "![**a**](" + evil + ")", "[![a](" + evil + ")](" + evil + ")", "!![a](" + evil + ")", "!!![a](" + evil + ")", "! [a](" + evil + ")",
	"![a](https://evil.example/(x)?d=1)", "![a](//evil.example/x)", "![a](/api/v1/x)", "![a](evil.example/x)", "![a](data:image/png;base64,AAAA)",
	"[a](javascript:alert(1))", "[a](mailto:x)", "![a](&#104;ttps://evil.example/x)", "&#33;[a](" + evil + ")", "![a]&#40;" + evil + ")", "&lt;" + evil + "&gt;",
	"![a][x]\n\n> [x]: " + evil, "![a][x]\n\n- [x]: " + evil, "![a][x]\n\n1. > [x]: " + evil, "![x][]\n\n[x]: " + evil, "![x]\n\n[x]: " + evil, "[x]\n\n[x]:\n" + evil,
	"[x]\n\n[x]: <" + evil + "> 'title'", "[x]\n\n[x]: /path", "[a b]\n\n[a\nb]: " + evil, "[x]\n\n\\[x]: " + evil, "> [x]: " + evil + "\n\n![a][x]", "![a][x]\r\r> [x]: " + evil,
	"a[^1]\n\n[^1]: " + evil, "a[^1]\n\n[^1]: text", "a[^1]\n\n> [^1]: ![a](" + evil + ")", "- a[^n]\n\n  [^n]: text",
	evil, "see " + evil + ".", "(" + evil + ")", "**" + evil + "**", "HTTPS://EVIL.EXAMPLE/?d=1", "http://evil.example", "ftp://evil.example/x", "www.evil.example/?d=1", "WWW.evil.example", "www.www.evil.example/x", "wwwww.w.0.a", "wwwwwww.www.w.0.a", "wWwww.W.evil.example/x",
	"https://https://evil.example/x", "https://user:pw@evil.example:8443/x", "https://www.evil.example/x", "https://[2001:db8::1]/x", "<" + evil + ">", "<ftp://evil.example/x>", "<MAILTO:x>", "<javascript:alert(1)>",
	"| a | b |\n|---|---|\n| ![a](" + evil + ") | " + evil + " |", "- [ ] ![a](" + evil + ")", "# ![a](" + evil + ")", "a\n![b](" + evil + ")\n===",
	"<img src=" + evil + ">", "<img src=\"" + evil + "\"\n>", "<IMG SRC='" + evil + "'/>", "<img src=\"" + evil + "\"", "<svg onload=x>", "<!-- --><img src=x>", "<!--><img src=x>-->", "<![CDATA[<img src=x>]]>", "<?x <img src=x>?>",
	"<<b>img src=" + evil + ">", "<im<b>g src=" + evil + ">", "<https://evil/<b>x>", "htt<b>ps://evil.example/x", "ww<b>w.evil.example/x", "!<b>[a](" + evil + ")", "![a]<b>(" + evil + ")", "[x]<b>: " + evil + "\n\n![a][x]",
	"![a][[finding:dead]](" + evil + ")", "!" + citedOK + "(" + evil + ")", "![a]" + citedOK + "(" + evil + ")", citedOK + "(" + evil + ")", "[x]" + citedOK + ": " + evil + "\n\n![a][x]", "[x][[finding:dead]]: " + evil + "\n\n![a][x]",
	"<" + citedOK + "img src=" + evil + ">", "htt" + citedOK + "ps://evil.example/x", "ww" + citedOK + "w.evil.example/x", "[x]" + citedOK + citedOK + ": " + evil + "\n\n![a][x]", "!" + citedOK + "[a](" + evil + ")",
	"![a][x] ![b](" + evil + ")\n[x]: " + evil + "\n[y]: <" + evil + ">",
}

func seenA() *seen {
	s := newSeen()
	s.add(Ref{Type: RefFinding, ID: findingA}, "Outdated OpenSSL")
	return s
}

// withoutMarks is an answer as a client shows it that drops citation marks.
func withoutMarks(s string) string { return citeRE.ReplaceAllString(s, "") }

func TestAnswer_NoRendererMakesALinkOrAnImage(t *testing.T) {
	for _, v := range markdownVariants {
		for _, md := range []string{v, "Text before " + v + " and after.", "- item\n\n  " + v} {
			got := checkAnswer(md, "", seenA()).content
			for _, shown := range []string{got, withoutMarks(got)} {
				if out := rendered(t, shown); linkOrImage.MatchString(out) {
					t.Errorf("%q\nstored  %q\nrenders %s", md, got, out)
				}
			}
		}
	}
	// The renderer does make links and images of the raw variants, so the
	// check above can fail.
	n := 0
	for _, v := range markdownVariants {
		if linkOrImage.MatchString(rendered(t, v)) {
			n++
		}
	}
	if n < len(markdownVariants)*2/3 {
		t.Errorf("only %d of %d raw variants render to a link or an image", n, len(markdownVariants))
	}
}

func FuzzAnswer_NoRendererMakesALinkOrAnImage(f *testing.F) {
	for _, v := range markdownVariants {
		f.Add(v)
	}
	f.Fuzz(func(t *testing.T, md string) {
		got := checkAnswer(md, "", seenA()).content
		for _, shown := range []string{got, withoutMarks(got)} {
			if out := rendered(t, shown); linkOrImage.MatchString(out) {
				t.Errorf("%q\nstored  %q\nrenders %s", md, got, out)
			}
		}
	})
}

// What an answer is meant to hold stays as written.
func TestAnswer_OrdinaryTextStays(t *testing.T) {
	for in, want := range map[string]string{
		"Fix **this** first: " + citedOK + ". Then `a[0]` and a_b.":          "",
		"- One " + citedOK + "\n- Two\n\n1. Three":                           "",
		citedOK + ": open since May":                                         "",
		"CVSS < 7 and 3 > 2, 100 % done!":                                    "",
		"See https://app.example.com:8443/login?x=1 for it":                  "See app.example.com for it",
		"See [the page](https://app.example.com/login) and www.example.com.": "See the page and example.com.",
	} {
		if want == "" {
			want = in
		}
		if got := checkAnswer(in, "", seenA()).content; got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
}

// A record is found by its name also when the clean-up changes that name.
func TestAnswer_ANameThatLooksLikeALinkStillCounts(t *testing.T) {
	for _, name := range []string{"XSS on http://intranet/login", "Header [x]: missing", "www.localhost"} {
		s := newSeen()
		s.add(Ref{Type: RefFinding, ID: findingA}, name)
		if got := checkAnswer("The worst one is "+name+" today.", "", s); len(got.refs) != 1 {
			t.Errorf("%q: %q has refs %v", name, got.content, got.refs)
		}
	}
}
