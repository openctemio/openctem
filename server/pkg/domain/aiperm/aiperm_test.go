package aiperm_test

import (
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/aiperm"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

func TestRenamedAI_PairsAreOneToOne(t *testing.T) {
	pairs := aiperm.Pairs()
	if len(pairs) != 9 {
		t.Fatalf("%d pairs, want 9", len(pairs))
	}
	seen := map[string]bool{}
	for _, p := range pairs {
		old, now := p[0], p[1]
		if seen[old] || seen[now] || old == now {
			t.Errorf("%v: a name is used twice", p)
		}
		seen[old], seen[now] = true, true
		if aiperm.Canonical(old) != now || aiperm.Canonical(now) != now {
			t.Errorf("Canonical of %v", p)
		}
		if aiperm.Stored(now) != old || aiperm.Stored(old) != old {
			t.Errorf("Stored of %v", p)
		}
		for _, name := range p {
			if got := aiperm.Spellings(name); !slices.Equal(got, []string{old, now}) {
				t.Errorf("Spellings(%s) = %v", name, got)
			}
		}
		// The catalogue offers the new name only.
		if !permission.Permission(now).IsValid() {
			t.Errorf("%s is not in the catalogue", now)
		}
		if slices.Contains(permission.ToStrings(permission.AllPermissions()), old) {
			t.Errorf("the catalogue still lists %s", old)
		}
	}
	if aiperm.Canonical("assets:read") != "assets:read" || aiperm.Stored("assets:read") != "assets:read" ||
		!slices.Equal(aiperm.Spellings("assets:read"), []string{"assets:read"}) {
		t.Error("an unrenamed permission changed")
	}
}

func TestRenamedAI_Lists(t *testing.T) {
	in := []string{"ai_triage:read", "ai:runs:read", "assets:read"}
	if got := aiperm.CanonicalAll(in); !slices.Equal(got, []string{"ai:runs:read", "assets:read"}) {
		t.Errorf("CanonicalAll = %v", got)
	}
	if got := aiperm.StoredAll(in); !slices.Equal(got, []string{"ai_triage:read", "assets:read"}) {
		t.Errorf("StoredAll = %v", got)
	}
	if got := aiperm.SpellingsAll(in); !slices.Equal(got, []string{"ai_triage:read", "ai:runs:read", "assets:read"}) {
		t.Errorf("SpellingsAll = %v", got)
	}
	if got := aiperm.WithBothSpellings(in); !slices.Equal(got, []string{"ai:runs:read", "assets:read", "ai_triage:read"}) {
		t.Errorf("WithBothSpellings = %v", got)
	}
	if aiperm.CanonicalAll(nil) != nil || aiperm.StoredAll(nil) != nil || aiperm.SpellingsAll(nil) != nil {
		t.Error("a nil list became a list")
	}
	if got := aiperm.CanonicalAll([]string{}); got == nil {
		t.Error("an empty list became nil")
	}
}

func TestRenamedAI_SearchVariants(t *testing.T) {
	for _, pair := range aiperm.Pairs() {
		for _, typed := range pair {
			if got := aiperm.SearchVariants("gave " + typed); !slices.Equal(got, []string{"gave " + pair[0], "gave " + pair[1]}) {
				t.Errorf("SearchVariants(%q) = %v", typed, got)
			}
		}
	}
	if got := aiperm.SearchVariants("assets:read"); !slices.Equal(got, []string{"assets:read"}) {
		t.Errorf("an ordinary word = %v", got)
	}
}
