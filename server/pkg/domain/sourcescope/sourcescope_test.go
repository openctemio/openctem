package sourcescope

import (
	"encoding/json"
	"errors"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func part(t *testing.T, js string) (Part, error) {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(js), &v); err != nil {
		t.Fatal(err)
	}
	return ParsePart(v)
}

func TestParsePart(t *testing.T) {
	p, err := part(t, `{"v":1,"part":1,"parts":2,"objects":[
		{"kind":"scan","id":"41","name":"Weekly\u0000 servers\u202e","ranges":["10.44.0.7/24","10.0.0.0-10.0.0.255","nonsense"],"names":["App.example.com"],
		 "asset_list_ids":["61"],"policy_id":"<x>","repository_id":"5"}],
		"gaps":[{"kind":"scan_zone","reason":"forbidden"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	o := p.Objects[0]
	if o.Name != "Weekly servers" || !slices.Equal(o.Ranges, []string{"10.44.0.0/24", "10.0.0.0/24"}) ||
		!slices.Equal(o.Names, []string{"app.example.com"}) || o.PolicyID != "" || o.RepositoryID != "5" {
		t.Fatalf("object %+v", o)
	}
	if !o.Incomplete {
		t.Fatal("an object with an entry nobody could read is not complete")
	}
}

func TestParsePart_Refused(t *testing.T) {
	for name, js := range map[string]string{
		"another version":  `{"v":2,"part":1,"parts":1}`,
		"part zero":        `{"v":1,"part":0,"parts":1}`,
		"after the last":   `{"v":1,"part":3,"parts":2}`,
		"too many parts":   `{"v":1,"part":1,"parts":1001}`,
		"unknown kind":     `{"v":1,"part":1,"parts":1,"objects":[{"kind":"tenant","id":"1"}]}`,
		"an id with a tag": `{"v":1,"part":1,"parts":1,"objects":[{"kind":"scan","id":"<b>"}]}`,
		"unknown gap":      `{"v":1,"part":1,"parts":1,"gaps":[{"kind":"scan","reason":"tired"}]}`,
		"not an object":    `"all of it"`,
		"too large":        `{"v":1,"part":1,"parts":1,"objects":[{"kind":"scan","id":"1","definition":"` + strings.Repeat("x", MaxPartBytes) + `"}]}`,
	} {
		if _, err := part(t, js); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAssemble(t *testing.T) {
	one := Part{V: 1, Part: 1, Parts: 2, Objects: []Object{{Kind: KindAssetList, SourceID: "2", Name: "big", Ranges: []string{"10.0.0.1"}}},
		Gaps: []Gap{{Kind: KindZone, Reason: GapForbidden}}}
	two := Part{V: 1, Part: 2, Parts: 2, Objects: []Object{
		{Kind: KindAssetList, SourceID: "2", Ranges: []string{"10.0.0.1", "10.0.0.2"}, Incomplete: true}, {Kind: KindScan, SourceID: "2"}}}
	s, err := Assemble([]Part{two, one})
	if err != nil || len(s.Objects) != 2 {
		t.Fatalf("%+v %v", s, err)
	}
	if o := s.Objects[0]; o.Name != "big" || !o.Incomplete || !slices.Equal(o.Ranges, []string{"10.0.0.1", "10.0.0.2"}) {
		t.Fatalf("continued object %+v", o)
	}
	if s.CompleteKind(KindZone) || !s.CompleteKind(KindScan) {
		t.Fatal("a kind with a gap is not complete")
	}
	for name, parts := range map[string][]Part{"none": nil, "one of two": {one}, "one twice": {one, one}} {
		if _, err := Assemble(parts); !errors.Is(err, ErrIncomplete) {
			t.Errorf("%s: %v", name, err)
		}
	}
	other := two
	other.Parts = 3
	if _, err := Assemble([]Part{one, other}); !errors.Is(err, ErrInvalid) {
		t.Errorf("parts of two scopes: %v", err)
	}
}

func TestMergeKnown(t *testing.T) {
	prev := Object{Ranges: []string{"10.0.0.1", "10.0.0.2"}, Names: []string{"a.example.com"}}
	if got := MergeKnown(prev, Object{Ranges: []string{"10.0.0.3"}}); len(got.Ranges) != 1 || len(got.Names) != 0 {
		t.Fatalf("a complete read replaces: %+v", got)
	}
	got := MergeKnown(prev, Object{Ranges: []string{"10.0.0.3", "10.0.0.1"}, Incomplete: true})
	if !slices.Equal(got.Ranges, []string{"10.0.0.3", "10.0.0.1", "10.0.0.2"}) || !slices.Equal(got.Names, []string{"a.example.com"}) {
		t.Fatalf("an incomplete read erased entries: %+v", got)
	}
}

// The blocks of a range hold exactly its addresses, and there are few.
func TestRangePrefixes(t *testing.T) {
	for in, want := range map[string][]string{
		"10.0.0.0/8":                      {"10.0.0.0/8"},
		"0.0.0.0-255.255.255.255":         {"0.0.0.0/0"},
		"192.0.2.5":                       {"192.0.2.5/32"},
		"192.0.2.5-192.0.2.9":             {"192.0.2.5/32", "192.0.2.6/31", "192.0.2.8/31"},
		"255.255.255.254-255.255.255.255": {"255.255.255.254/31"},
		"2001:db8::1-2001:db8::4":         {"2001:db8::1/128", "2001:db8::2/127", "2001:db8::4/128"},
	} {
		r, err := ParseRange(in)
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		var got []string
		for _, p := range r.Prefixes() {
			got = append(got, p.String())
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", in, got, want)
		}
	}
	for _, in := range []string{"0.0.0.1-255.255.255.254", "::1-ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe"} {
		r, _ := ParseRange(in)
		sum, prev := new(big.Int), netip.Addr{}
		for _, p := range r.Prefixes() {
			if prev.IsValid() && p.Addr() != prev.Next() {
				t.Fatalf("%s: a gap before %s", in, p)
			}
			prev = lastOf(p)
			sum.Add(sum, new(big.Int).Lsh(big.NewInt(1), uint(p.Addr().BitLen()-p.Bits())))
		}
		want := new(big.Int).Sub(new(big.Int).SetBytes(r.Last.AsSlice()), new(big.Int).SetBytes(r.First.AsSlice()))
		if sum.Cmp(want.Add(want, big.NewInt(1))) != 0 || len(r.Prefixes()) > 254 {
			t.Fatalf("%s: %d blocks hold %s addresses, want %s", in, len(r.Prefixes()), sum, want)
		}
	}
	for _, in := range []string{"", "10.0.0.9-10.0.0.1", "10.0.0.1-2001:db8::1", "fe80::1%eth0", "10.0.0.0/33", "::ffff:10.0.0.0/120"} {
		if _, err := ParseRange(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}
