package evidence

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/safetext"
	"github.com/openctemio/openctem/server/pkg/safetext/linksample"
)

type listed struct {
	Name string
	In   string
	Gone []string
	Same bool
}

func secretList(t *testing.T) []listed {
	t.Helper()
	raw, err := os.ReadFile("../../safetext/testdata/secrets.json")
	if err != nil {
		t.Fatal(err)
	}
	var out []listed
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if len(out) < 40 {
		t.Fatalf("only %d samples were read", len(out))
	}
	return out
}

// hidesMore are samples without a secret in which storing hides a setting or a
// reference beside a name. Such a value is kept and can be shown to who may see it.
var hidesMore = map[string]bool{
	"settings beside a secret name": true, "empty values": true, "references": true, "paths and parameter names": true, "references of a shell": true,
	"a hidden value in brackets": true,
}

// SECURITY: the two lists of samples every place that hides secrets shares.
func TestRedactText_SharedLists(t *testing.T) {
	linksample.Check(t, RedactText)
	for _, c := range secretList(t) {
		t.Run(c.Name, func(t *testing.T) {
			out := RedactText(c.In)
			if c.Same && out != c.In && !hidesMore[c.Name] {
				t.Errorf("a text without a secret changed: %q", out)
			}
			if shown := ShownText(c.In); c.Same && shown != c.In {
				t.Errorf("a stored text without a secret is shown as %q", shown)
			}
			for _, v := range c.Gone {
				if strings.Contains(out, v) || strings.Contains(safetext.WithoutHidden(out), v) {
					t.Errorf("%q is left in %q", v, out)
				}
			}
		})
	}
}

// Storing takes the bracket behind a value that was hidden before as a part of
// it. It is kept with the value, and what is stored does not change again.
func TestRedactText_HiddenValueInBrackets(t *testing.T) {
	out := RedactText("a (secret=******) and more")
	if out != "a (secret=«secret:token#1» and more" || RedactText(out) != out {
		t.Errorf("%q, then %q", out, RedactText(out))
	}
}

// SECURITY: a value that is encoded in an address is hidden also where it stands
// decoded, when it is stored and when it is shown.
func TestMask_ValueEncodedInAnAddress(t *testing.T) {
	it := Item{Kind: KindHTTPExchange, HTTP: &HTTP{Request: &HTTPRequest{Method: "GET", URL: "https://h.example/a?db_token=first%2F77%2Bpart&id=1"},
		Response: &HTTPResponse{Status: 200, Body: "<p>hello, first/77+part</p> it is 100%"}}}
	shown := Shown(it)
	masked, _ := Mask(it)
	for name, out := range map[string]Item{"shown": shown, "stored": masked} {
		all := out.HTTP.Request.URL + out.HTTP.Response.Body
		if strings.Contains(all, "77") || !strings.Contains(all, "&id=1") || !strings.Contains(all, "it is 100%") {
			t.Errorf("%s: %q", name, all)
		}
	}
}

// SECURITY: so many open lists that the finder hides the last ones as one.
func TestRedactText_TooManyOpenLists(t *testing.T) {
	text := strings.Repeat(`password:["a`, 20_000) + `",b:"x"] token:["first",c:"77part"] and the end`
	if out := ShownText(text); strings.Contains(out, "77part") {
		t.Errorf("left: %q", out[len(out)-200:])
	}
}

// What stands around a secret is the proof: only the value goes.
func TestRedactText_KeepsWhatIsAround(t *testing.T) {
	for name, c := range map[string]struct {
		in   string
		gone string
		keep []string
	}{
		"parameter behind it": {"GET https://h.example/a?access_token=first77part&id=1%27+OR+1=1&x=2 HTTP/1.1", "first77part", []string{"&id=1%27+OR+1=1&x=2", "?access_token="}},
		"field of a form":     {"user=alice&password=first77part&comment=<b>proof</b>", "first77part", []string{"user=alice&password=", "&comment=<b>proof</b>"}},
		"connection string":   {"Server=db.example;Password=first77part;Database=shop", "first77part", []string{"Server=db.example;Password=", ";Database=shop"}},
		"JSON member":         {`{"id":7,"password":"first77part","role":"admin"}`, "first77part", []string{`{"id":7,"password":"`, `","role":"admin"}`}},
		"user of a link":      {"GET https://a1b2,x=c3d4e5f6a7b8c9d0:@h.example/a?id=1 HTTP/1.1", "c3d4e5f6a7b8c9d0", []string{"GET https://", ":@h.example/a?id=1 HTTP/1.1"}},
		"page element":        {"<td>token=first77part</td><td>proof</td>", "first77part", []string{"<td>token=", "</td><td>proof</td>"}},
	} {
		t.Run(name, func(t *testing.T) {
			out := RedactText(c.in)
			if strings.Contains(out, c.gone) {
				t.Errorf("%q is left in %q", c.gone, out)
			}
			for _, k := range c.keep {
				if !strings.Contains(out, k) {
					t.Errorf("%q is missing in %q", k, out)
				}
			}
		})
	}
	for _, s := range []string{`{"token":null,"secret":false,"ok":true}`, "password=***", "password: [REDACTED] here"} {
		if out := RedactText(s); out != s {
			t.Errorf("%q changed to %q", s, out)
		}
	}
}
