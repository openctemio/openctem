package safetext

import (
	"strings"
	"testing"
)

func TestCutWhole(t *testing.T) {
	key := "AKIAIOSFODNN7EXAMPLE"
	for name, tc := range map[string]struct {
		in   string
		max  int
		want string
	}{
		"short":                 {"two words", 20, "two words"},
		"at a word's end":       {"two words more", 9, "two words"},
		"in a word":             {"two words more", 7, "two "},
		"in a secret":           {"id " + key + " end", 12, "id "},
		"in a value":            {`password="q7RkZz81" end`, 14, ""},
		"after a secret":        {"id " + key + " end more", 24, "id " + key + " "},
		"no room":               {"two words", 0, ""},
		"one long word":         {strings.Repeat("a", 900), 500, strings.Repeat("a", 500)},
		"character of bytes":    {"một hai", 3, ""},
		"other kinds of spaces": {"mot\u3000haiba", 8, "mot\u3000"},
	} {
		if got := CutWhole(tc.in, tc.max); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

func TestMapKeys_LosesNoValue(t *testing.T) {
	in := map[string]any{"a": 1, "a\u200b": 2, "\u200ba": 3, "b": 4}
	for range 20 { // the order of a map changes
		var given []string
		got := MapKeys(in, Clean, func(k string, v any) any { given = append(given, k); return v })
		if len(got) != 4 || got["a"] != 1 || got["b"] != 4 || got["a (2)"] != 2 || got["a (3)"] != 3 {
			t.Fatalf("%v", got)
		}
		if strings.Contains(strings.Join(given, ""), "(") {
			t.Fatalf("a value was given the numbered name: %q", given)
		}
	}
}
