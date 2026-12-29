package tenant

import (
	"errors"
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
	// Scripts and emoji that need a joiner, and right-to-left names, are fine.
	for _, name := range []string{"Công ty Nguyễn", "شرکت نمونه\u200cها", "חברה", "Lab \U0001f469\u200d\U0001f52c"} {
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
	if got := PersonalOrgName("\u202e", "person@example.com", "en"); got != "person's organization" {
		t.Errorf("only hidden characters: %q", got)
	}
}
