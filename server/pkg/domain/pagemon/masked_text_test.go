package pagemon

import (
	"slices"
	"strings"
	"testing"
)

// A text stored by an earlier version of the masking is no change of the page,
// and a real change beside it is still one, without the old line in the diff.
func TestSameContent_TextHiddenInAnotherWay(t *testing.T) {
	w := Watch{Mode: ModeFull}
	known := func(string) bool { return true }
	build := func(line, end string) Snapshot {
		return Build(capture("https://shop.example.org/", "<html><body><p>"+line+"</p><p>"+end+"</p></body></html>"), w, known)
	}
	for name, c := range map[string]struct{ stored, page string }{
		"not hidden then":        {`password = "first77 part" ok`, `password = "first77 part" ok`},
		"a piece hidden then":    {`password="«secret:token#1» first77part"`, `password="https://portal.example.com/x first77part"`},
		"another number or kind": {"Cookie: a=«secret:token#3»", "Cookie: a=first77part"},
	} {
		t.Run(name, func(t *testing.T) {
			now := build(c.page, "same")
			at := slices.IndexFunc(now.Text, func(l string) bool { return strings.Contains(l, "«secret:") })
			if at < 0 {
				t.Fatalf("nothing is hidden in %q", now.Text)
			}
			before := now
			before.Text = slices.Clone(now.Text)
			before.Text[at] = c.stored
			before.ContentHash = before.hash()
			if !now.SameContent(before) {
				t.Errorf("a change was seen: %q, %q", before.Text, now.Text)
			}
			changed := build(c.page, "other")
			if changed.SameContent(before) {
				t.Error("a real change was not seen")
			}
			d, sum, _ := Compare(before, changed)
			if sum.LinesAdded != 1 || sum.LinesRemoved != 1 || !slices.Equal(d.LinesAdded, []string{"other"}) || !slices.Equal(d.LinesRemoved, []string{"same"}) {
				t.Errorf("the diff is +%q -%q", d.LinesAdded, d.LinesRemoved)
			}
		})
	}
	// The diff of a real change does not carry an old value on.
	before := build("one", "two")
	before.Text = []string{`password = "first77 part" old`}
	before.ContentHash = before.hash()
	if d, _, _ := Compare(before, build("one", "two")); len(d.LinesRemoved) != 1 || strings.Contains(d.LinesRemoved[0], "first77") || !strings.HasSuffix(d.LinesRemoved[0], " old") {
		t.Errorf("removed lines %q", d.LinesRemoved)
	}
	if before.Text[0] != `password = "first77 part" old` {
		t.Error("the stored snapshot changed")
	}
	// What stands around a hidden value still counts.
	if build("Cookie: a=first77part", "x").SameContent(build("Cookie: b=first77part", "x")) {
		t.Error("another name is a change")
	}
}
