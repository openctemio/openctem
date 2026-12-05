package templatefact

import (
	"errors"
	"testing"
)

const familyFile = `schema: 1
families:
  - id: robots-file
    reason: both request /robots.txt
    templates: [robots-txt, robots-txt-endpoint]
`

func TestFamilies_ParseAndLookup(t *testing.T) {
	c, err := Parse([]byte(familyFile))
	if err != nil || len(c.Families) != 1 || len(c.Entries) != 0 {
		t.Fatalf("a file of families only parses: %v %+v", err, c)
	}
	m, err := Compile("t", nil, c.Families...)
	if err != nil {
		t.Fatal(err)
	}
	if m.Family("robots-txt") != "robots-file" || m.Family(" robots-txt-endpoint ") != "robots-file" || m.Family("security-txt") != "" || m.Families() != 1 {
		t.Fatalf("lookup: %q %q", m.Family("robots-txt"), m.Family("security-txt"))
	}
	var nilMap *Map
	if nilMap.Family("robots-txt") != "" || nilMap.Families() != 0 {
		t.Fatal("nil map names no family")
	}
}

func TestFamilies_Refusals(t *testing.T) {
	for name, f := range map[string]Family{
		"one template":   {ID: "f", Reason: "r", Templates: []string{"a"}},
		"no reason":      {ID: "fa", Templates: []string{"a", "b"}},
		"bad template":   {ID: "fa", Reason: "r", Templates: []string{"a", "B C"}},
		"twice":          {ID: "fa", Reason: "r", Templates: []string{"a", "a"}},
		"bad id":         {ID: "-", Reason: "r", Templates: []string{"a", "b"}},
		"multi-line why": {ID: "fa", Reason: "r\nx", Templates: []string{"a", "b"}},
	} {
		if err := f.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want invalid, got %v", name, err)
		}
	}
	// A template in two families would link unrelated checks through it.
	_, err := Compile("t", nil, Family{ID: "f1", Reason: "r", Templates: []string{"a", "b"}}, Family{ID: "f2", Reason: "r", Templates: []string{"b", "c"}})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("template in two families: %v", err)
	}
	_, err = Compile("t", nil, Family{ID: "f1", Reason: "r", Templates: []string{"a", "b"}}, Family{ID: "f1", Reason: "r", Templates: []string{"c", "d"}})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("family id twice: %v", err)
	}
	if _, err := Parse([]byte("schema: 1\nfamilies:\n  - id: x1\n    reason: r\n    templates: [a, b]\n    extra: 1\n")); err == nil {
		t.Fatal("unknown key accepted")
	}
}
