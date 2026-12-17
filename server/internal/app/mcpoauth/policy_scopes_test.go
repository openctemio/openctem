package mcpoauth

import (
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
