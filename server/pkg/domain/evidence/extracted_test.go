package evidence

import (
	"reflect"
	"strings"
	"testing"
)

func found(rule, label, matcher string, body string, extracted ...string) Record {
	it := Item{Kind: KindHTTPExchange, Label: label, Extracted: extracted,
		HTTP: &HTTP{Request: &HTTPRequest{URL: "https://shop.test/app.js"}, Response: &HTTPResponse{Status: 200, Body: body}}}
	it.Match = bodyMatch(it.HTTP.Response, extracted, matcher)
	return Record{RuleID: rule, Item: it}
}

// What a check for credentials extracted is hidden, also when its value says
// nothing about itself, and wherever else it is in the item.
func TestRecordShown_ExtractedCredentials(t *testing.T) {
	const body = `<p>sunflower</p> and sunflower again`
	for name, rec := range map[string]Record{
		"rule":    found("generic-tokens", "", "", body, "sunflower"),
		"label":   found("x1", "exposures/tokens/shop-api-key", "", body, "sunflower"),
		"matcher": found("x1", "", "password", body, "sunflower"),
		"keys":    found("exposed-ssh-keys", "", "", body, "sunflower"),
		"short":   found("default-password", "", "", "<p>x</p>", "abc"),
	} {
		t.Run(name, func(t *testing.T) {
			before := found(rec.RuleID, rec.Item.Label, "", rec.Item.HTTP.Response.Body, rec.Item.Extracted...)
			before.Item.Match = copied(rec.Item).Match
			out := rec.Shown()
			if got := allText(t, out); strings.Contains(got, "sunflower") || strings.Contains(got, "abc") {
				t.Errorf("left in %s", got)
			}
			if len(out.Extracted) != 1 || out.Extracted[0] != noValuePlaceholder {
				t.Errorf("extracted %q", out.Extracted)
			}
			for _, m := range out.Match {
				if m.Start != nil && out.HTTP.Response.Body[*m.Start:*m.End] != noValuePlaceholder {
					t.Errorf("the match is on %q", out.HTTP.Response.Body[*m.Start:*m.End])
				}
			}
			if !reflect.DeepEqual(rec, before) {
				t.Error("the stored record changed")
			}
			if again := (Record{RuleID: rec.RuleID, Item: out}).Shown(); !reflect.DeepEqual(again, out) {
				t.Errorf("a second time gives %s", allText(t, again))
			}
		})
	}
}

// Everything else a check extracts is the proof, and stays.
func TestRecordShown_ExtractedProofStays(t *testing.T) {
	for _, rec := range []Record{
		found("nginx-version", "", "version", "nginx/1.24.0", "1.24.0"),
		found("robots-txt", "", "", "Disallow: /admin", "/admin"),
		found("keyboard-layout", "monkeypox", "", "sunflower", "sunflower"),
		found("password-reset-page", "", "", "see /reset and 2.4.1", "/reset", "https://shop.test/reset", "v2.4.1"),
		found("api-token-page", "", "", "", "«secret:token#1»"),
	} {
		if out := rec.Shown(); !reflect.DeepEqual(out, rec.Item) {
			t.Errorf("%s: became %s", rec.RuleID, allText(t, out))
		}
	}
}

// bodyMatch are the matches of the first extracted value in the body.
func bodyMatch(r *HTTPResponse, extracted []string, matcher string) []Match {
	at := strings.Index(r.Body, extracted[0])
	if at < 0 {
		return []Match{{Location: locResponse, Part: partBody, Matcher: matcher}}
	}
	end := at + len(extracted[0])
	return []Match{{Location: locResponse, Part: partBody, Start: &at, End: &end, Matcher: matcher}}
}
