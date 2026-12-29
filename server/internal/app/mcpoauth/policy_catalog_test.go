package mcpoauth

import (
	"errors"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// Every scope of the catalog can be listed in a policy, alone and in a policy
// that lists all the others: a new scope of another shape fails here.
func TestValidatePolicy_EveryScopeOfTheCatalog(t *testing.T) {
	var all []string
	for _, sc := range mcpoauth.AllScopes() {
		all = append(all, string(sc))
	}
	for _, sc := range all {
		if err := ValidatePolicy(&tenantdom.MCPSettings{Scopes: []string{sc}}); err != nil {
			t.Errorf("only %s: %v", sc, err)
		}
		others := slices.DeleteFunc(slices.Clone(all), func(x string) bool { return x == sc })
		if err := ValidatePolicy(&tenantdom.MCPSettings{Scopes: others}); err != nil {
			t.Errorf("all but %s: %v", sc, err)
		}
	}
	for _, bad := range []string{"mcp:bogus", "mcp:bogus.read", "", "mcp:", "mcp:.read", "mcp:read."} {
		if err := ValidatePolicy(&tenantdom.MCPSettings{Scopes: []string{bad}}); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%q: %v, want refused", bad, err)
		}
	}
}
