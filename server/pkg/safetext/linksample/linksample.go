// Package linksample holds texts with a secret and a link in every order. Each
// place that hides secrets in a text is tested with them: a rule for links must
// never take the place of the rule for the secret beside it.
package linksample

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/safetext"
)

const (
	secret = "first77part"
	second = "last88part"
	link   = "https://portal.example.com/x"
	other  = "https://docs.example.net/y?z=1"
	kept   = "plainword"
)

// Texts are the samples by name. Each holds the word "plainword", which stays.
func Texts() map[string]string {
	shaped := "AKIA" + "MADEUPSAMPLE" + "7777"
	return map[string]string{
		"cookie, link behind":           kept + "\nCookie: sid=" + secret + "; next=" + link,
		"cookie, link in front":         kept + "\nCookie: next=" + link + "; sid=" + secret,
		"cookie, between links":         kept + "\nCookie: a=" + link + "; sid=" + secret + "; b=" + other + "; c=" + second,
		"cookie, link is the value":     kept + "\nCookie: next=https://portal.example.com/" + secret,
		"cookie, link in the value":     kept + "\nCookie: sid=" + secret + "|" + link + "|" + second,
		"cookie in a sentence":          kept + ` sent Cookie: next=` + link + "; sid=" + secret + " to " + other,
		"cookie in JSON":                `{"a": "` + kept + `", "Cookie": "next=` + link + "; sid=" + secret + `"}`,
		"set-cookie, link in front":     kept + "\nSet-Cookie: ref=" + link + "; Path=/\nSet-Cookie: sid=" + secret + "; Path=/",
		"set-cookie, unknown attribute": kept + "\nSet-Cookie: sid=" + secret + "; ref=" + link + "|" + second,
		"quoted, link behind":           kept + ` password="` + secret + " " + link + `"`,
		"quoted, link in front":         kept + ` password="` + link + " " + secret + `"`,
		"quoted, between links":         kept + ` password="` + link + " " + secret + " " + other + " " + second + `"`,
		"quoted, inside a link":         kept + ` password="https://portal.example.com/` + secret + `"`,
		"unquoted, link in front":       kept + " " + link + " password=" + secret,
		"unquoted, link behind":         kept + " password=" + secret + " " + other,
		"unquoted, part of a link":      kept + " password=https://portal.example.com/" + secret,
		"authorization, link behind":    kept + "\nAuthorization: Bearer " + secret + "\nReferer: " + link,
		"authorization, link in front":  kept + "\nReferer: " + link + "\nAuthorization: Bearer " + secret,
		"referer with a token":          kept + "\nReferer: " + link + "?access_token=" + secret,
		"query, first":                  kept + " " + link + "?access_token=" + secret + "&a=1",
		"query, last":                   kept + " " + link + "?a=1&password=" + secret,
		"query, other names":            kept + " " + link + "?auth_token=" + secret + "&secret_key=" + second,
		"query, known by its shape":     kept + " " + link + "?a=" + shaped + "&b=2",
		"path, known by its shape":      kept + " https://portal.example.com/" + shaped + "/x",
		"fragment":                      kept + " " + link + "#access_token=" + secret,
		"link with a password":          kept + " https://user:" + secret + "@portal.example.com/x",
		"link with only a password":     kept + " redis://:" + secret + "@portal.example.com:6379/0",
		"password with a colon":         kept + " https://user:" + secret + ":" + second + "@portal.example.com/x",
		"password, slashes escaped":     kept + ` {"url": "https:\/\/user:` + secret + `@portal.example.com\/x"}`,
		"password beside other links":   kept + " " + link + " https://user:" + secret + "@portal.example.com:8443/a@b " + other,
		"two links with a query":        kept + " " + link + "?token=" + secret + " " + other + "&token=" + second,
	}
}

// Check runs every text through hide and fails when a part of a secret is left,
// or when the text did not go through at all.
func Check(t *testing.T, hide func(string) string) {
	t.Helper()
	for name, in := range Texts() {
		t.Run(name, func(t *testing.T) {
			out := safetext.WithoutHidden(hide(in))
			for _, v := range []string{secret, second, "MADEUPSAMPLE"} {
				if strings.Contains(out, v) {
					t.Errorf("%q is left in %q", v, out)
				}
			}
			if !strings.Contains(out, kept) {
				t.Errorf("the text did not go through: %q", out)
			}
		})
	}
}
