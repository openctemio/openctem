package tenant

import "testing"

func TestWriteLanguage(t *testing.T) {
	cases := []struct {
		name   string
		stored GeneralSettings
		want   string
	}{
		{"nothing stored", GeneralSettings{}, ""},
		{"the default en nobody chose", GeneralSettings{Language: "en"}, ""},
		{"en chosen", GeneralSettings{Language: "en", LanguageChosen: true}, "en"},
		{"vi stored before the mark", GeneralSettings{Language: "vi"}, "vi"},
		{"vi chosen", GeneralSettings{Language: "vi", LanguageChosen: true}, "vi"},
		{"unknown code", GeneralSettings{Language: "xx", LanguageChosen: true}, ""},
		{"chosen but empty", GeneralSettings{LanguageChosen: true}, ""},
	}
	for _, c := range cases {
		if got := c.stored.WriteLanguage(); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	defaults := DefaultSettings().General
	if got := defaults.WriteLanguage(); got != "" {
		t.Errorf("a new organization writes %q", got)
	}
}
