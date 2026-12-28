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

// Whatever follows a secret, and wherever the limit falls, the cut is not in a
// secret, and what stays shows no part of its value once it is redacted.
func TestCutWhole_NoPartOfASecretStays(t *testing.T) {
	const part = 8
	for name, tc := range map[string]struct{ before, value string }{
		"key block":        {"config: ", strings.TrimSpace(genPEMKey(t))},
		"cloud key":        {"key ", "AKIAIOSFODNN7EXAMPLE"},
		"signed token":     {"jwt ", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36P"},
		"code host token":  {"gh ", "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"},
		"code host token2": {"pat ", "github_pat_11ABCDEFG0123456789_abcdefghijklmnop"},
		"chat token":       {"slack ", "xoxb-1234567890-abcdefghijkl"},
		"api key":          {"google ", "AIzaSyA1234567890abcdefghijklmnopqrstuv"},
		"bearer":           {"the header Authorization: Bearer ", "abcdef0123456789abcdef"},
		"basic, quoted":    {`it sent {"Authorization": "Basic `, "dXNlcjpwYXNzd29yZA=="},
		"negotiate":        {"> Authorization: Negotiate ", "YIIGhgYGKwYBBQUCoIIGejCCBnag"},
		"password":         {"the password: ", "hunter2supersecret"},
		"password, quoted": {`{"password":"`, "hunter2supersecret"},
		"query":            {"GET /cb?access_token=", "opaqueTOKEN123456"},
		"cookie":           {"seen\nCookie: ", "sid=CURLSESSION1; other=SECONDVALUE22"},
		"cookie, quoted":   {`seen {"Cookie": "`, "sid=JSONSESSION3; other=SECONDVALUE22"},
	} {
		for _, tail := range []string{"xyzuvwqrstuvwxyzabcdefghij", `"xyzuvwqrstuvwxyzabcdefghij`, ",xyzuvwqrstuvwxyzabcdefghij", "'xyzuvwqrstuvwxyzabcdefghij", " xyz uvw qrstuvwxyzabcdefghij"} {
			text := tc.before + tc.value + tail + " and more text"
			spans := FindSecrets(text)
			for limit := len(tc.before); limit <= len(tc.before)+len(tc.value)+20; limit++ {
				got := CutWhole(text, limit)
				if !strings.HasPrefix(text, got) || len(got) > limit {
					t.Fatalf("%s, limit %d: not a start of the text: %q", name, limit, got)
				}
				for _, sp := range spans {
					if sp.Start < len(got) && len(got) < sp.End {
						t.Errorf("%s, then %q, limit %d: cut in the %s at byte %d of %d", name, tail[:2], limit, sp.Kind, len(got)-sp.Start, sp.End-sp.Start)
						break
					}
				}
				shown := RedactSecrets(got)
				for i := 0; i+part <= len(tc.value); i++ {
					if strings.Contains(shown, tc.value[i:i+part]) {
						t.Fatalf("%s, then %q, limit %d: %q stays in %q", name, tail[:2], limit, tc.value[i:i+part], shown)
					}
				}
			}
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
