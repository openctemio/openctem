package assetlist

import (
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/assetselection"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

const (
	unitID  = "0190f0a0-0000-7000-8000-000000000001"
	ownerID = "0190f0a0-0000-7000-8000-000000000002"
)

func mustParse(t *testing.T, raw string) *assetselection.Selection {
	t.Helper()
	s, err := ParseSelection([]byte(raw), assetselection.PurposeScan)
	if err != nil {
		t.Fatalf("parse %s: %v", raw, err)
	}
	return s
}

// Spec R2: every field the form or the API may use is accepted.
func TestParseSelection_AllowedFields(t *testing.T) {
	for field, leaf := range map[string]string{
		"tag":             `{"field":"tag","op":"in","value":["env:prod"]}`,
		"tag_all":         `{"field":"tag_all","op":"in","value":["env:prod","web"]}`,
		"type":            `{"field":"type","op":"in","value":["domain","host"]}`,
		"name":            `{"field":"name","op":"in","value":["api-*"]}`,
		"criticality":     `{"field":"criticality","op":"in","value":["high"]}`,
		"exposure":        `{"field":"exposure","op":"in","value":["public"]}`,
		"environment":     `{"field":"environment","op":"in","value":["production"]}`,
		"internet_facing": `{"field":"internet_facing","op":"eq","value":true}`,
		"crown_jewel":     `{"field":"crown_jewel","op":"eq","value":true}`,
		"business_unit":   `{"field":"business_unit","op":"in","value":["` + unitID + `"]}`,
		"owner":           `{"field":"owner","op":"in","value":["` + ownerID + `"]}`,
		"technology":      `{"field":"technology","op":"in","value":["nginx"]}`,
		"provider":        `{"field":"provider","op":"in","value":["aws"]}`,
		"domain":          `{"field":"domain","op":"in","value":["example.com"]}`,
		"ip":              `{"field":"ip","op":"in","value":["192.0.2.0/24"]}`,
	} {
		t.Run(field, func(t *testing.T) {
			if s := mustParse(t, `{"v":1,"filter":`+leaf+`}`); s.Spec() == nil || s.Spec().Root == nil {
				t.Fatal("a rule without a filter")
			}
		})
	}
}

// Spec R1, R2, scenario "Bad rules": refused as a filter error (400), and the
// answer never repeats a value.
func TestParseSelection_Refused(t *testing.T) {
	const secret = "zz-secret-zz"
	for name, c := range map[string]struct {
		raw     string
		purpose assetselection.Purpose
		names   string // what the refusal must name
	}{
		"empty body":        {``, assetselection.PurposeScan, ""},
		"not an object":     {`["` + secret + `"]`, assetselection.PurposeScan, ""},
		"null":              {`null`, assetselection.PurposeScan, ""},
		"no version":        {`{"filter":{"tag":["x"]}}`, assetselection.PurposeScan, "v"},
		"other version":     {`{"v":2,"filter":{"tag":["x"]}}`, assetselection.PurposeScan, "v"},
		"no filter":         {`{"v":1}`, assetselection.PurposeScan, "filter"},
		"null filter":       {`{"v":1,"filter":null}`, assetselection.PurposeScan, "filter"},
		"empty filter":      {`{"v":1,"filter":{}}`, assetselection.PurposeScan, "filter"},
		"empty group":       {`{"v":1,"filter":{"all":[]}}`, assetselection.PurposeScan, "filter"},
		"empty value list":  {`{"v":1,"filter":{"field":"tag","op":"in","value":[]}}`, assetselection.PurposeScan, "filter"},
		"search text":       {`{"v":1,"filter":{"tag":["x"]},"q":"` + secret + `"}`, assetselection.PurposeScan, "q"},
		"sort":              {`{"v":1,"filter":{"tag":["x"]},"sort":["name"]}`, assetselection.PurposeScan, "sort"},
		"page":              {`{"v":1,"filter":{"tag":["x"]},"page":{"page":1}}`, assetselection.PurposeScan, "page"},
		"unknown key":       {`{"v":1,"filter":{"tag":["x"]},"mode":"` + secret + `"}`, assetselection.PurposeScan, "mode"},
		"unknown field":     {`{"v":1,"filter":{"field":"nonsense","op":"in","value":["` + secret + `"]}}`, assetselection.PurposeScan, "field"},
		"tenant":            {`{"v":1,"filter":{"field":"tenant_id","op":"in","value":["` + secret + `"]}}`, assetselection.PurposeScan, "field"},
		"a group":           {`{"v":1,"filter":{"field":"asset_group","op":"in","value":["` + unitID + `"]}}`, assetselection.PurposeScan, "asset_group"},
		"a scan changes it": {`{"v":1,"filter":{"field":"last_seen","op":"gte","value":"2026-01-01"}}`, assetselection.PurposeScan, "last_seen"},
		"not allowed, deep": {`{"v":1,"filter":{"all":[{"field":"tag","op":"in","value":["x"]},{"not":{"field":"coverage","op":"eq","value":"covered"}}]}}`, assetselection.PurposeScan, "coverage"},
		"unknown purpose":   {`{"v":1,"filter":{"tag":["x"]}}`, assetselection.Purpose(secret), "purpose"},
		"trailing data":     {`{"v":1,"filter":{"tag":["x"]}} {}`, assetselection.PurposeScan, ""},
		"too large":         {`{"v":1,"filter":{"tag":["` + strings.Repeat("x", assetselection.MaxBytes) + `"]}}`, assetselection.PurposeScan, ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseSelection([]byte(c.raw), c.purpose)
			fe, ok := filterspec.AsError(err)
			if !ok {
				t.Fatalf("want a filter error, got %v", err)
			}
			if !strings.Contains(err.Error(), c.names) {
				t.Fatalf("the refusal does not name %q: %v", c.names, err)
			}
			for _, d := range fe.Details {
				if strings.Contains(d.Path+d.Reason+d.Value, secret) {
					t.Fatalf("the refusal repeats a value: %+v", d)
				}
			}
		})
	}
}

// The stored form reads back as the same rule, and is what the digest covers.
func TestSelection_StoredForm(t *testing.T) {
	a := mustParse(t, `{"v":1,"filter":{"tag":["env:prod"],"type":["host"]}}`)
	raw, err := a.JSON()
	if err != nil {
		t.Fatal(err)
	}
	b := mustParse(t, string(raw))
	again, err := b.JSON()
	if err != nil || string(again) != string(raw) {
		t.Fatalf("the stored form is not stable: %v\n%s\n%s", err, raw, again)
	}
	if a.Digest() == "" || a.Digest() != b.Digest() {
		t.Fatalf("digests differ for one rule: %q %q", a.Digest(), b.Digest())
	}
	spaced := mustParse(t, "{ \"filter\": {\"type\": [\"host\"], \"tag\": [\"env:prod\"]},\n \"v\": 1 }")
	if spaced.Digest() != a.Digest() {
		t.Fatal("spacing and key order must not change the digest")
	}
	if c := mustParse(t, `{"v":1,"filter":{"tag":["env:prod"]}}`); c.Digest() == a.Digest() {
		t.Fatal("another rule has the same digest")
	}
}

// A rule accepted when sent must also be readable once stored: the stored form
// is longer than the shorthand a caller may send.
func TestParseSelection_StoredFormFitsToo(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"v":1,"filter":{"any":[`)
	for i := range 40 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"field":"name","op":"in","value":["` + strings.Repeat("a", 190) + `","` + strings.Repeat("b", 190) + `"]}`)
	}
	b.WriteString(`]}}`)
	s, err := ParseSelection([]byte(b.String()), assetselection.PurposeScan)
	if err != nil {
		return // refused up front is fine
	}
	raw, err := s.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSelection(raw, assetselection.PurposeScan); err != nil {
		t.Fatalf("accepted but not readable from storage: %v", err)
	}
}

// Spec R14: a tag under an odd number of negations keeps assets out.
func TestSelection_TagsRead(t *testing.T) {
	got := mustParse(t, `{"v":1,"filter":{"all":[
		{"field":"tag","op":"in","value":["env:prod"]},
		{"field":"tag_all","op":"in","value":["web","edge"]},
		{"field":"tag","op":"not_in","value":["decommissioned"]},
		{"not":{"field":"tag","op":"in","value":["lab"]}},
		{"not":{"field":"tag","op":"not_in","value":["twice"]}},
		{"not":{"field":"tag","op":"in","value":["env:prod"]}},
		{"field":"provider","op":"in","value":["not-a-tag"]}
	]}}`).TagsRead()
	slices.Sort(got.Includes)
	slices.Sort(got.Excludes)
	if want := []string{"edge", "env:prod", "twice", "web"}; !slices.Equal(got.Includes, want) {
		t.Errorf("includes %v, want %v", got.Includes, want)
	}
	if want := []string{"decommissioned", "env:prod", "lab"}; !slices.Equal(got.Excludes, want) {
		t.Errorf("excludes %v, want %v", got.Excludes, want)
	}
}

// Spec R11: the ids whose record must exist, wherever they stand.
func TestSelection_References(t *testing.T) {
	r := mustParse(t, `{"v":1,"filter":{"all":[
		{"not":{"field":"business_unit","op":"in","value":["`+unitID+`"]}},
		{"any":[{"field":"owner","op":"in","value":["`+ownerID+`"]},{"field":"owner","op":"in","value":["`+ownerID+`"]}]}
	]}}`).References()
	if len(r.BusinessUnits) != 1 || r.BusinessUnits[0].String() != unitID {
		t.Errorf("business units %v", r.BusinessUnits)
	}
	if len(r.Owners) != 1 || r.Owners[0].String() != ownerID {
		t.Errorf("owners %v", r.Owners)
	}
}
