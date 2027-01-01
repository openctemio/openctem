package mcpoauth

import (
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// An organization that never listed scopes lets members grant every scope,
// write scopes included (each write still runs only after the person
// confirms it in the console, within their own permissions). A listed
// policy is kept exactly: a scope it leaves out is never grantable.
func TestAllowsScope_EveryScopeUnlessListed(t *testing.T) {
	writes := []mcpoauth.Scope{mcpoauth.ScopeFindingsComment, mcpoauth.ScopeFindingsPropose, mcpoauth.ScopePentestDraft}
	for _, sc := range append([]mcpoauth.Scope{mcpoauth.ScopeFindingsRead, mcpoauth.ScopeAssetsRead}, writes...) {
		if !allowsScope(tenantdom.MCPSettings{}, sc) {
			t.Errorf("default policy refuses %s", sc)
		}
	}
	readOnly := tenantdom.MCPSettings{Scopes: []string{string(mcpoauth.ScopeFindingsRead)}}
	for _, sc := range writes {
		if allowsScope(readOnly, sc) {
			t.Errorf("a policy listing only a read scope allows %s", sc)
		}
	}
	if allowsScope(readOnly, mcpoauth.ScopeAssetsRead) {
		t.Error("a policy allows a read scope it does not list")
	}
	got := allowedScopes(tenantdom.MCPSettings{}, []mcpoauth.Scope{mcpoauth.ScopeFindingsRead, mcpoauth.ScopeFindingsComment})
	if len(got) != 2 {
		t.Errorf("default policy filtered %v", got)
	}
}

// A listed wide scope allows the narrower ones inside it, and nothing else. A narrow
// one never allows the wide one.
func TestAllowsScope_AListedScopeCoversTheOnesInsideIt(t *testing.T) {
	for listed, want := range map[mcpoauth.Scope][]mcpoauth.Scope{
		mcpoauth.ScopeRead: {mcpoauth.ScopeAssetsRead, mcpoauth.ScopeComplianceRead, mcpoauth.ScopeFindingsRead, mcpoauth.ScopePathsRead,
			mcpoauth.ScopePentestRead, mcpoauth.ScopeRead, mcpoauth.ScopeScopeRead, mcpoauth.ScopeTasksRead},
		mcpoauth.ScopeWork: {mcpoauth.ScopeFindingsComment, mcpoauth.ScopeFindingsPropose, mcpoauth.ScopeWork},
		mcpoauth.ScopeWrite: {mcpoauth.ScopeFindingsComment, mcpoauth.ScopeFindingsPropose, mcpoauth.ScopeFindingsWork,
			mcpoauth.ScopePentestDraft, mcpoauth.ScopeWork, mcpoauth.ScopeWrite},
		mcpoauth.ScopeFindingsWork:    {mcpoauth.ScopeFindingsWork},
		mcpoauth.ScopeFindingsRead:    {mcpoauth.ScopeFindingsRead},
		mcpoauth.ScopeFindingsPropose: {mcpoauth.ScopeFindingsPropose},
		mcpoauth.ScopeWorkTake:        {mcpoauth.ScopeWorkTake},
	} {
		got := allowedScopes(tenantdom.MCPSettings{Scopes: []string{string(listed)}}, mcpoauth.AllScopes())
		if !slices.Equal(got, want) {
			t.Errorf("a list with %s allows %v, want %v", listed, got, want)
		}
	}
}
