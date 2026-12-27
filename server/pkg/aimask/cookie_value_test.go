package aimask

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/safetext"
)

// SECURITY: a cookie value is hidden up to its real end, whatever characters it
// has and wherever the header stands.
func TestMask_CookieValueHiddenToItsEnd(t *testing.T) {
	const v, w = "first77part", "last88part"
	values := map[string]string{
		"plain":         v + w,
		"equals sign":   v + "=" + w + "==",
		"padded":        v + w + "=",
		"colon":         v + ":" + w,
		"comma":         v + "," + w,
		"brackets":      v + "[" + w + "]",
		"braces":        v + "{" + w + "}",
		"ampersand":     v + "&" + w,
		"percent":       v + "%3D" + w,
		"link":          "https://" + v + ".example.com/" + w,
		"link, then":    "https://" + v + ".example.com/x|" + w,
		"placeholder":   "SECRET_1" + v + ".SECRET_2." + w,
		"a password":    "password=" + v + "&" + w,
		"quoted":        `"` + v + " " + w + `"`,
		"quoted, parts": `"` + v + "; " + w + `"`,
		"invisible":     v + "\u200b" + w,
	}
	places := map[string][2]string{
		"line":            {"Cookie: a=1; sid=", "; b=2"},
		"line, last":      {"Cookie: sid=", ""},
		"line, set":       {"Set-Cookie: sid=", "; Path=/; Secure"},
		"client output":   {"> Cookie: sid=", "; b=2\n> Accept: */*"},
		"command":         {"curl -H $Cookie: sid=", "; b=2$ https://203.0.113.9/"},
		"sentence":        {"The client sent Cookie: sid=", "; b=2 and got 200."},
		"unknown part":    {"Set-Cookie: sid=1; note=", "; Path=/"},
		"flag with text":  {"Set-Cookie: sid=1; Secure=", ""},
		"folded together": {"Set-Cookie: a=1; Path=/, sid=", "; Secure"},
		"written break":   {`HTTP/1.1 200 OK\r\nSet-Cookie: sid=`, `; Path=/\r\nServer: web`},
	}
	for place, around := range places {
		for name, value := range values {
			t.Run(place+"/"+name, func(t *testing.T) {
				quote := "'"
				if strings.Contains(value, quote) {
					quote = `"`
				}
				in := strings.ReplaceAll(around[0], "$", quote) + value + strings.ReplaceAll(around[1], "$", quote)
				for policy, p := range map[string]Policy{"full": FullPolicy(), "real data": RealPolicy(false)} {
					out := newMasker(t, p).MaskText(in)
					for _, part := range []string{v, w} {
						if strings.Contains(safetext.WithoutHidden(out), part) {
							t.Errorf("%s: %q left in %q", policy, part, out)
						}
					}
				}
			})
		}
	}
}

// A header without a name=value pair is a value, padded or not; what the
// standard knows behind it stays.
func TestMask_CookieWithoutAName(t *testing.T) {
	for in, want := range map[string]string{
		"Cookie: ZGVhZGJlZWZkZWFkYmVlZg==":                 "Cookie: SECRET_1",
		"Set-Cookie: ZGVhZGJlZWZkZWFkYmVlZg==; Secure":     "Set-Cookie: SECRET_1; Secure",
		"Set-Cookie: sid=1; Path=/; Priority=High":         "Set-Cookie: sid=SECRET_1; Path=/; Priority=High",
		`{"Set-Cookie": ["a=x; Path=/", "b=y; HttpOnly"]}`: `{"Set-Cookie": ["a=SECRET_1; Path=/", "b=SECRET_2; HttpOnly"]}`,
	} {
		if got := newMasker(t, FullPolicy()).MaskText(in); got != want {
			t.Errorf("%s: got %s", in, got)
		}
	}
}

// A secret that a link reaches into is hidden behind the link too.
func TestMask_SecretBehindALink(t *testing.T) {
	out := newMasker(t, FullPolicy()).MaskText(`password="https://portal.example.com/x tail77part"`)
	if strings.Contains(out, "tail77part") {
		t.Errorf("got %q", out)
	}
}

// A model that got the secrets may not repeat one, also when the masker hides
// more than the value.
func TestReal_CookieValueOfAnUnknownPartRemoved(t *testing.T) {
	m := newMasker(t, RealPolicy(true))
	m.MaskText("Set-Cookie: sid=user77value; note=other77=value; Path=/u/123456")
	for _, v := range []string{"user77value", "other77=value"} {
		if out, _ := m.Unmasker().Unmask("It is " + v + " ."); strings.Contains(out, v) {
			t.Errorf("the secret came back: %q", out)
		}
	}
}
