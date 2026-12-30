package role

import (
	"maps"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
)

// builtInNames are the names of the built-in roles as the pages show them, by
// slug and language. A test compares them with the web's dictionaries.
var builtInNames = map[string]map[string]string{
	"owner":                 {"en": "Owner", "vi": "Chủ sở hữu"},
	"admin":                 {"en": "Administrator", "vi": "Quản trị viên"},
	"member":                {"en": "Member", "vi": "Thành viên"},
	"viewer":                {"en": "Viewer", "vi": "Người xem"},
	rolekey.Remediator:      {"en": "Remediator", "vi": "Người khắc phục"},
	rolekey.RemediationLead: {"en": "Remediation lead", "vi": "Trưởng nhóm khắc phục"},
}

// BuiltInNames returns a copy of the built-in role names, by slug and language.
func BuiltInNames() map[string]map[string]string {
	out := make(map[string]map[string]string, len(builtInNames))
	for slug, names := range builtInNames {
		out[slug] = maps.Clone(names)
	}
	return out
}

// IsBuiltInName reports whether name reads as a built-in role's name in any
// language. A custom role may not take one: people choose a role by its name.
func IsBuiltInName(name string) bool {
	key := nameKey(name)
	for _, names := range builtInNames {
		for _, n := range names {
			if nameKey(n) == key {
				return true
			}
		}
	}
	return false
}

// SameName reports whether two role names read the same.
func SameName(a, b string) bool { return nameKey(a) == nameKey(b) }

// nameKey is what a reader sees of a name: compatibility forms and case
// folded, invisible characters dropped, runs of spaces made one.
func nameKey(name string) string {
	visible := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, name)
	return strings.Join(strings.Fields(strings.ToLower(norm.NFKC.String(visible))), " ")
}
