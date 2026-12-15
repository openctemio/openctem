package scope

import (
	"testing"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The walk handles wider patterns first and keeps the trust's order for
// the answer.
func TestCITrustWanted_Order(t *testing.T) {
	w := ciTrustWanted([]string{"git.example.com/team/sub/app", "git.example.com/team/sub/*", "GIT.example.com/team/*", "git.example.com/team/*", ""})
	if len(w.patterns) != 3 || w.patterns[0] != "git.example.com/team/sub/app" {
		t.Fatalf("patterns %v", w.patterns)
	}
	if w.order[0] != "git.example.com/team/*" || w.order[1] != "git.example.com/team/sub/*" || w.order[2] != "git.example.com/team/sub/app" {
		t.Fatalf("order %v", w.order)
	}
	held := map[string]ciTrustHold{"git.example.com/team/sub/*": {has: true}}
	if c, _, ok := w.covering(held, "git.example.com/team/sub/app"); !ok || c != "git.example.com/team/sub/*" {
		t.Fatalf("covering %q %v", c, ok)
	}
	if _, _, ok := w.covering(map[string]ciTrustHold{}, "git.example.com/team/sub/app"); ok {
		t.Fatal("a wider pattern without an entry covers nothing")
	}
}

// A verified run syncs the trust only when a pattern lacks its answer: no
// link and no wider entry, or a covered pattern still holding an entry.
func TestLinksCover_CoveredPatterns(t *testing.T) {
	id := shared.NewID()
	wide, narrow := "git.example.com/team/*", "git.example.com/team/sub/app"
	link := func(p string, target *shared.ID) scopedom.CITrustLink {
		return scopedom.CITrustLink{Pattern: p, TargetID: target}
	}
	cases := []struct {
		name  string
		links []scopedom.CITrustLink
		want  bool
	}{
		{"covered, no link of its own", []scopedom.CITrustLink{link(wide, &id)}, true},
		{"covered but still holding an entry", []scopedom.CITrustLink{link(wide, &id), link(narrow, &id)}, false},
		{"covered, link records a person's deletion", []scopedom.CITrustLink{link(wide, &id), link(narrow, nil)}, true},
		{"wide entry deleted by a person: narrow needs its own", []scopedom.CITrustLink{link(wide, nil)}, false},
		{"nothing linked", nil, false},
	}
	for _, c := range cases {
		if got := linksCover(c.links, []string{wide, narrow}); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
