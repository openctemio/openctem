package evidence

import (
	"fmt"
	"hash/fnv"
	"strings"
	"testing"
)

func testMark(v string) string {
	h := fnv.New64a()
	_, _ = h.Write([]byte(v))
	out, n := make([]byte, 8), h.Sum64()
	for i := range out {
		out[i], n = 'a'+byte(n%26), n/26
	}
	return string(out)
}

func placeholder(kind, value string) string {
	return fmt.Sprintf("«secret:%s__%s#1»", kind, testMark(value))
}

func TestMaskTexts_AValueKeepsItsPlaceholder(t *testing.T) {
	first, values := MaskTexts([]string{"Cookie: a=five-value-5", "https://a.example.com/?token=one-value-1"}, testMark)
	if len(values) != 2 || first[0] != "Cookie: a="+placeholder("cookie", "five-value-5") {
		t.Fatalf("%q %v", first, values)
	}
	// Another secret before it, and the same value in another text.
	later, _ := MaskTexts([]string{"Cookie: z=other-value; a=five-value-5", "see five-value-5"}, testMark)
	if want := placeholder("cookie", "five-value-5"); !strings.HasSuffix(later[0], want) || later[1] != "see "+want {
		t.Errorf("later = %q, want %s", later, want)
	}
	// Another value in the same place is another placeholder.
	other, _ := MaskTexts([]string{"Cookie: a=five-value-6"}, testMark)
	if other[0] == first[0] {
		t.Error("two values share a placeholder")
	}
}

func TestMaskTexts_LongestKindFits(t *testing.T) {
	out, _ := MaskTexts([]string{"Authorization: Bearer abcdefgh-1"}, testMark)
	if want := "Authorization: Bearer " + placeholder("authorization", "abcdefgh-1"); out[0] != want {
		t.Errorf("%q, want %q", out[0], want)
	}
}

func TestMaskTexts_KeepsPlaceholdersOfTheText(t *testing.T) {
	out, values := MaskTexts([]string{"Cookie: sid=«secret:cookie#1»; b=real-value-1"}, testMark)
	if want := "Cookie: sid=«secret:cookie#1»; b=" + placeholder("cookie", "real-value-1"); out[0] != want || len(values) != 1 {
		t.Errorf("text = %q, values = %v", out[0], values)
	}
}

// The console says "values of 4 or more characters" next to a text and in the
// finding form (findings.evidenceItems.hiddenInText,
// pentest.findingForm.hiddenAfterSave). Change those words with this limit.
func TestMaskTexts_HidesFromFourCharacters(t *testing.T) {
	out, _ := MaskTexts([]string{"password=q7x", "password=q7xz"}, testMark)
	if out[0] != "password=q7x" {
		t.Errorf("three characters: %q", out[0])
	}
	if strings.Contains(out[1], "q7xz") {
		t.Errorf("four characters: %q", out[1])
	}
}

func FuzzMaskTexts_PutBackIsTheOriginal(f *testing.F) {
	f.Add("Cookie: sid=abcd1234; x=«secret:cookie#1»\npassword=secret token: cookie")
	f.Add(`{"token":"a\"b-value"} https://u:pass-word@h.example.com/?key=a%20b+c`)
	f.Fuzz(func(t *testing.T, s string) {
		out, values := MaskTexts([]string{s, s}, testMark)
		var pairs []string
		for p, v := range values {
			pairs = append(pairs, p, v)
		}
		if got := strings.NewReplacer(pairs...).Replace(out[0]); got != s {
			t.Errorf("%q came back as %q through %q", s, got, out[0])
		}
	})
}
