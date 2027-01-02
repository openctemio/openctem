package rolekey

import (
	"encoding/json"
	"testing"
)

func TestKey_EdgesTranslateBothWays(t *testing.T) {
	type body struct {
		Role Key  `json:"role"`
		Opt  *Key `json:"opt,omitempty"`
	}
	for _, in := range []string{
		`{"role":"fixer","opt":"fix_lead"}`,
		`{"role":"remediator","opt":"remediation_lead"}`,
	} {
		var b body
		if err := json.Unmarshal([]byte(in), &b); err != nil {
			t.Fatal(err)
		}
		if b.Role != "fixer" || *b.Opt != "fix_lead" {
			t.Errorf("%s reads as %+v", in, b)
		}
		out, _ := json.Marshal(b)
		if string(out) != `{"role":"remediator","opt":"remediation_lead"}` {
			t.Errorf("%s answers %s", in, out)
		}
	}
}

// Only the two pairs are translated: anything else, close spellings included,
// stays what it is and is refused where roles are checked.
func TestStoredAndShown_LeaveOtherKeysAlone(t *testing.T) {
	for _, k := range []string{"", "owner", "admin", "member", "viewer", "Fixer", "remediators", "fixer "} {
		if Stored(k) != k || Shown(k) != k || len(All(k)) != 1 {
			t.Errorf("%q changed: %q %q %v", k, Stored(k), Shown(k), All(k))
		}
	}
	for _, p := range pairs {
		if Stored(p[1]) != p[0] || Stored(p[0]) != p[0] || Shown(p[0]) != p[1] || Shown(p[1]) != p[1] {
			t.Errorf("pair %v", p)
		}
	}
}

func TestShownCounts(t *testing.T) {
	out, _ := json.Marshal(ShownCounts(map[string]int{"fixer": 2, "remediator": 1, "member": 4}))
	if string(out) != `{"member":4,"remediator":3}` {
		t.Errorf("counts %s", out)
	}
}

func TestKey_ScansEitherKey(t *testing.T) {
	for _, src := range []any{"remediator", []byte("remediator"), "fixer"} {
		var s string
		if err := Into(&s).Scan(src); err != nil || s != "fixer" {
			t.Errorf("%v: %q %v", src, s, err)
		}
	}
	s := "x"
	if err := Into(&s).Scan(nil); err != nil || s != "" {
		t.Errorf("NULL: %q %v", s, err)
	}
	if err := Into(&s).Scan(3); err == nil {
		t.Error("a number is not a role key")
	}
}
