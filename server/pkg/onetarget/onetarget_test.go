package onetarget

import (
	"encoding/json"
	"os"
	"testing"
)

type table struct {
	Cases []struct {
		Target  string `json:"target"`
		Sent    string `json:"sent"`
		Refused string `json:"refused"`
	} `json:"cases"`
}

func TestOf_SharedTable(t *testing.T) {
	raw, err := os.ReadFile("testdata/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var f table
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) < 50 {
		t.Fatalf("the table has %d cases", len(f.Cases))
	}
	for _, c := range f.Cases {
		got, err := Of(c.Target)
		if c.Refused != "" {
			if err == nil {
				t.Errorf("Of(%q) = %q, want it refused: %s", c.Target, got, c.Refused)
			}
			continue
		}
		if err != nil || got != c.Sent {
			t.Errorf("Of(%q) = %q, %v; want %q", c.Target, got, err, c.Sent)
			continue
		}
		// What is sent is one value already: every later check that applies
		// the rule again leaves it as it is.
		if again, err := Of(got); err != nil || again != got {
			t.Errorf("Of(%q) again = %q, %v", got, again, err)
		}
	}
}

func FuzzOf(f *testing.F) {
	for _, s := range []string{"example.com", "https://example.com/a,b", "[2001:db8::1]:443", "a%2Cb", "https://a@b/ c"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got, err := Of(s)
		if err != nil {
			return
		}
		for _, r := range got {
			if Separates(r) {
				t.Fatalf("Of(%q) = %q still holds %q", s, got, r)
			}
		}
		if again, err := Of(got); err != nil || again != got {
			t.Fatalf("Of(%q) = %q, again %q, %v", s, got, again, err)
		}
	})
}
