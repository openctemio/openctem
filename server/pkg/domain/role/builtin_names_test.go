package role_test

import (
	"encoding/json"
	"maps"
	"os"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
)

// The reserved names are the names people see: the same six roles, in both
// languages, as the web's two lists of role names.
func TestBuiltInNames_MatchTheShownNames(t *testing.T) {
	names := role.BuiltInNames()
	var slugs []string
	for _, r := range permission.SystemRoles() {
		slugs = append(slugs, r.Slug)
	}
	if got := slices.Sorted(maps.Keys(names)); !slices.Equal(got, slices.Sorted(slices.Values(slugs))) {
		t.Fatalf("reserved names cover %v, the built-in roles are %v", got, slugs)
	}
	for _, lang := range []string{"en", "vi"} {
		raw, err := os.ReadFile("../../../../web/src/lib/i18n/dictionaries/" + lang + "/org.json")
		if err != nil {
			t.Fatal(err)
		}
		var dict map[string]any
		if err := json.Unmarshal(raw, &dict); err != nil {
			t.Fatal(err)
		}
		for slug, byLang := range names {
			for _, prefix := range []string{"org.role.", "org.systemRole."} {
				if shown := dict[prefix+rolekey.Shown(slug)]; shown != byLang[lang] {
					t.Errorf("%s %s%s: the page shows %v, reserved is %q", lang, prefix, slug, shown, byLang[lang])
				}
			}
		}
	}
}

func TestIsBuiltInName(t *testing.T) {
	for _, name := range []string{
		"Owner", "administrator", " VIEWER ", "Remediation   lead", "Remediator\u200b", "\uff2fwner",
		"Người khắc phục", "QUẢN TRỊ VIÊN", "Ngu\u031bo\u031b\u0300i xem",
	} {
		if !role.IsBuiltInName(name) {
			t.Errorf("%q is a built-in role's name", name)
		}
	}
	for _, name := range []string{"", "Owners", "Payments viewer", "Người khắc phục web", "Fixer"} {
		if role.IsBuiltInName(name) {
			t.Errorf("%q is free", name)
		}
	}
}
