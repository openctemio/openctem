package mcpoauth

import (
	"slices"
	"testing"
)

// The whole list of what a wide scope contains. A change of it is a change of what
// organizations allow with the scopes they have listed.
func TestContains_IsExactlyThisList(t *testing.T) {
	want := map[Scope][]Scope{
		ScopeRead:  {ScopeAssetsRead, ScopeComplianceRead, ScopeFindingsRead, ScopePathsRead, ScopePentestRead, ScopeScopeRead, ScopeTasksRead},
		ScopeWork:  {ScopeFindingsComment, ScopeFindingsPropose},
		ScopeWrite: {ScopeFindingsComment, ScopeFindingsPropose, ScopeFindingsWork, ScopePentestDraft, ScopeWork},
	}
	for _, wide := range AllScopes() {
		for _, narrow := range AllScopes() {
			if got, w := Contains(wide, narrow), wide == narrow || slices.Contains(want[wide], narrow); got != w {
				t.Errorf("Contains(%s, %s) = %v, want %v", wide, narrow, got, w)
			}
		}
	}
	if Contains("mcp:unknown", ScopeRead) || Contains(ScopeRead, "mcp:unknown") || Contains("mcp:unknown", "mcp:unknown") {
		t.Error("a scope that does not exist contains something or is contained")
	}
}

// What a scope contains gives nothing that the scope itself does not give. The other
// way round, a new scope inside a wide one makes this fail until somebody decides
// whether the lists that name the wide one allow it.
func TestContains_FollowsThePermissions(t *testing.T) {
	for _, wide := range AllScopes() {
		has := Permissions([]Scope{wide})
		for _, narrow := range AllScopes() {
			inside := !slices.ContainsFunc(Permissions([]Scope{narrow}), func(p string) bool { return !slices.Contains(has, p) })
			if Contains(wide, narrow) != inside {
				t.Errorf("Contains(%s, %s) = %v; its permissions are inside: %v", wide, narrow, Contains(wide, narrow), inside)
			}
			if Contains(wide, narrow) && IsWrite(narrow) && !IsWrite(wide) {
				t.Errorf("%s only reads and contains %s", wide, narrow)
			}
		}
	}
}
