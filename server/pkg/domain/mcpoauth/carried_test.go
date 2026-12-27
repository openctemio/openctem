package mcpoauth

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// "Work for you" and "Read what you may read" follow the table of kinds of
// work: every permission is carried by one of the two, or by no scope at all.
func TestWideScopesFollowTheKindsOfWork(t *testing.T) {
	for _, p := range permission.AllPermissions() {
		read := slices.Contains(catalog[ScopeRead].perms, p)
		work := slices.Contains(catalog[ScopeWrite].perms, p)
		if read && work {
			t.Errorf("%s is carried by both", p)
		}
		if (read || work) == NeverOverMCP(string(p)) {
			t.Errorf("%s: read %v, work %v, never carried %v", p, read, work, NeverOverMCP(string(p)))
		}
		if read && !strings.HasSuffix(string(p), ":read") {
			t.Errorf("%s is no reading", p)
		}
	}
}

// Of the permissions a person needs for approvals, secrets and
// administration, a connection carries these three, each for one act that is
// not that. Another one needs its reason in aiact's table and here.
func TestOnlyTheseAreCarriedForANarrowerAct(t *testing.T) {
	var got []string
	for _, p := range permission.AllPermissions() {
		if aiact.DecideAct(aiact.Settings{}, string(p)) == aiact.WayNever && !NeverOverMCP(string(p)) {
			got = append(got, string(p))
		}
	}
	slices.Sort(got)
	if want := []string{"attack_surface:scope:write", "findings:credentials:read", "findings:verify"}; !slices.Equal(got, want) {
		t.Errorf("carried for a narrower act: %v, want %v", got, want)
	}
}

// The two wide scopes carry exactly the permissions of
// testdata/carried.txt. A role that gets another permission, or a permission
// moved to another kind of work, widens nothing until its line is added here
// and read by a reviewer.
func TestWideScopesArePinned(t *testing.T) {
	raw, err := os.ReadFile("testdata/carried.txt")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			want[line] = true
		}
	}
	for _, s := range []Scope{ScopeRead, ScopeWrite} {
		for _, p := range catalog[s].perms {
			if line := string(s) + " " + string(p); !want[line] {
				t.Errorf("%s carries %s: add the line `%s` to testdata/carried.txt after a review", s, p, line)
			} else {
				delete(want, line)
			}
		}
	}
	for line := range want {
		t.Errorf("testdata/carried.txt says %q, and no scope carries it", line)
	}
}
