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
// work: every permission is carried by one of the two, only by a scope of its
// own, or by no scope at all.
func TestWideScopesFollowTheKindsOfWork(t *testing.T) {
	for _, p := range permission.AllPermissions() {
		read := slices.Contains(catalog[ScopeRead].perms, p)
		work := slices.Contains(catalog[ScopeWrite].perms, p)
		if read && work {
			t.Errorf("%s is carried by both", p)
		}
		out := NeverOverMCP(string(p)) || aiact.OwnScopeOnly(string(p))
		if (read || work) == out {
			t.Errorf("%s: read %v, work %v, left out %v", p, read, work, out)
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
		if aiact.DecideAct(aiact.Settings{}, string(p), aiact.Facts{}) == aiact.WayNever && !NeverOverMCP(string(p)) {
			got = append(got, string(p))
		}
	}
	slices.Sort(got)
	if want := []string{"attack_surface:scope:write", "findings:credentials:read", "findings:verify"}; !slices.Equal(got, want) {
		t.Errorf("carried for a narrower act: %v, want %v", got, want)
	}
}

// What a person allows by itself is on the scope made for it and on no other,
// today's or a later one, and that scope does give it.
func TestOwnScopeOnly_IsOnItsScopeAndNoOther(t *testing.T) {
	want := map[permission.Permission][]Scope{
		"ai:work:assign_own": {"mcp:work.take"},
	}
	for _, p := range permission.AllPermissions() {
		if aiact.OwnScopeOnly(string(p)) != (want[p] != nil) {
			t.Errorf("%s: only by its own scope %v, want %v", p, aiact.OwnScopeOnly(string(p)), want[p] != nil)
		}
	}
	for p, scopes := range want {
		var got []Scope
		for _, s := range AllScopes() {
			if slices.Contains(Permissions([]Scope{s}), string(p)) {
				got = append(got, s)
			}
		}
		if !slices.Equal(got, scopes) {
			t.Errorf("%s is given by %v, want %v", p, got, scopes)
		}
	}
}

// Every permission is named once: in testdata/carried.txt with its wide scope,
// or in testdata/not_carried.txt with why it is left out. A new one fails here
// until somebody decides.
func TestEveryPermissionIsInOrOut(t *testing.T) {
	named := map[string]string{}
	for _, file := range []string{"testdata/carried.txt", "testdata/not_carried.txt"} {
		for line := range pinned(t, file) {
			i := strings.LastIndex(line, " ")
			why, p := line[:i], line[i+1:]
			if other, twice := named[p]; twice {
				t.Errorf("%s is named twice: %q and %q", p, other, why)
			}
			named[p] = why
		}
	}
	for _, p := range permission.AllPermissions() {
		why, ok := named[string(p)]
		delete(named, string(p))
		want := "never"
		switch {
		case !ok:
			t.Errorf("%s is new: name it in testdata/carried.txt or testdata/not_carried.txt after a review", p)
			continue
		case slices.Contains(catalog[ScopeRead].perms, p):
			want = string(ScopeRead)
		case slices.Contains(catalog[ScopeWrite].perms, p):
			want = string(ScopeWrite)
		case aiact.OwnScopeOnly(string(p)):
			want = "own scope"
		}
		if why != want {
			t.Errorf("%s is named %q, and it is %q", p, why, want)
		}
	}
	for p, why := range named {
		t.Errorf("%q names %s, which is no permission", why, p)
	}
}

// pinned reads the lines of a list in testdata.
func pinned(t *testing.T, file string) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	lines := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			lines[line] = true
		}
	}
	return lines
}

// The two wide scopes carry exactly the permissions of
// testdata/carried.txt. A role that gets another permission, or a permission
// moved to another kind of work, widens nothing until its line is added here
// and read by a reviewer.
//
// SECURITY: a normal connection asks for both, so a line added here gives that
// permission to every connection people already have, without anybody being
// asked again. Administration, decisions on other people's requests and
// secrets never get one.
func TestWideScopesArePinned(t *testing.T) {
	want := pinned(t, "testdata/carried.txt")
	for _, s := range []Scope{ScopeRead, ScopeWrite} {
		for _, p := range catalog[s].perms {
			if line := string(s) + " " + string(p); !want[line] {
				t.Errorf("%s carries %s: every connection with this scope would get it at once. Add the line `%s` to testdata/carried.txt only after a review", s, p, line)
			} else {
				delete(want, line)
			}
		}
	}
	for line := range want {
		t.Errorf("testdata/carried.txt says %q, and no scope carries it", line)
	}
}
