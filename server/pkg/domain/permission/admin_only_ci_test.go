package permission

import "testing"

// A CI trust puts the projects it accepts into scope by itself and authorizes
// uploads. Only administrators, who see all assets, may change one: a person
// with limited access never holds the permission. Whoever takes it off this
// list has to hold such a trust until somebody with full access confirms it,
// like a connector.
func TestCITrustIsAdminOnly(t *testing.T) {
	if !IsAdminOnly(CIWrite.String()) {
		t.Fatal("scans:ci:write can be given to people who do not see all assets")
	}
}
