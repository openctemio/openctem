package tenant

import (
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Characters nobody sees can turn a sentence that holds the name around.
var hiddenNames = map[string]string{
	"right-to-left override": "Acme\u202e moc.live",
	"isolate":                "Acme\u2066",
	"direction mark":         "Acme\u200f",
	"zero width space":       "Ac\u200bme",
	"tag characters":         "Acme\U000e0041",
	"line break":             "Acme\nCorp",
	"line separator":         "Acme\u2028Corp",
	"not text":               "Acme\xff",

	"soft hyphen":                   "Ac\u00adme",
	"grapheme joiner":               "Acme\u034f",
	"Hangul fillers":                "Acme\u3164",
	"Hangul filler, half width":     "Acme\uffa0",
	"Hangul filler, jamo":           "Acme\u115f",
	"Khmer vowel nobody sees":       "Acme\u17b4",
	"variation selector":            "Acme\ufe00",
	"deprecated format character":   "Acme\u206a",
	"braille blank":                 "Acme\u2800Corp",
	"joiner in Latin letters":       "Ac\u200dme",
	"non-joiner in Latin letters":   "Ac\u200cme",
	"joiner at the end":             "شرکت\u200c",
	"joiner between two scripts":    "شرکت\u200cAcme",
	"two joiners":                   "نمونه\u200c\u200cها",
	"joiner beside one emoji":       "Lab \U0001f52c\u200dAcme",
	"joiner behind an emoji":        "Lab \U0001f52c\u200d",
	"non-joiner between emoji":      "\U0001f469\u200c\U0001f52c",
	"two selectors on an emoji":     "Lab \u2764\ufe0f\ufe0f",
	"selector on a letter":          "Acme\ufe0f",
	"selector on a digit":           "Acme 1\ufe0f",
	"other selector on an emoji":    "Lab \u2764\ufe00",
	"Mongolian selector on another": "Acme\u180b",
	"two Mongolian selectors":       "ᠯ\u180b\u180b",
	"only a filler":                 "\u3164",
	"only joiners":                  "\u200d\u200c",
	"only spaces":                   " \u00a0\u3000",
}

func TestOrganizationName_RefusesCharactersNobodySees(t *testing.T) {
	for what, name := range hiddenNames {
		if _, err := NewTenant(name, "acme", "someone"); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("new, %s: %v", what, err)
		}
		org := &Tenant{name: "Acme"}
		if err := org.UpdateName(name); !errors.Is(err, shared.ErrValidation) || org.Name() != "Acme" {
			t.Errorf("renamed, %s: %v, now %q", what, err, org.Name())
		}
	}
	// Letters that need a joiner, accents typed apart, emoji and right-to-left names are fine.
	for _, name := range []string{"Công ty Nguyễn", "Nguye\u0302\u0303n", "שׁלום", "חברה", "Lab \U0001f52c", "Acme  Corp",
		"شرکت نمونه\u200cها", "نمونهٔ\u200cها", "श्री क्\u200dष", "ශ්\u200dරී", "ᠮᠣᠩᠭᠣᠯ\u180b",
		"Lab \U0001f469\u200d\U0001f52c", "Lab \U0001f469\U0001f3fd\u200d\U0001f52c", "\u2764\ufe0f Acme", "\u2764\ufe0e Acme",
		"\u2764\ufe0f\u200d\U0001f525", "Acme 1\ufe0f\u20e3"} {
		if _, err := NewTenant(name, "acme", "someone"); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
}

// An organization named before the rule keeps its name, also when a form sends
// it back unchanged.
func TestOrganizationName_ExistingNameStays(t *testing.T) {
	for what, name := range hiddenNames {
		org := &Tenant{name: name}
		if err := org.UpdateName(name); err != nil || org.Name() != name {
			t.Errorf("%s: %v, now %q", what, err, org.Name())
		}
	}
}

// The name made from a person's own name never stops their sign-up.
func TestPersonalOrgName_HasNoHiddenCharacters(t *testing.T) {
	for what, name := range hiddenNames {
		if _, err := NewTenant(PersonalOrgName(name, "person@example.com", "en"), "acme", "someone"); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	// Cut in the middle of letters that a joiner stands between.
	long := strings.Repeat("ن", maxOrgNameRunes-1) + "\u200cن"
	if _, err := NewTenant(PersonalOrgName(long, "person@example.com", "en"), "acme", "someone"); err != nil {
		t.Errorf("cut behind a joiner: %v", err)
	}
	if got := PersonalOrgName("\u202e\u3164", "person@example.com", "en"); got != "person's organization" {
		t.Errorf("only hidden characters: %q", got)
	}
}
