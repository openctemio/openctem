package permission

import (
	"slices"
	"strings"
)

// IsReadScope reports whether p is a read-only permission (its last segment is
// "read" or "view"). API keys cannot write on the REST API, so a key may carry
// only such scopes; a write scope would make the key look more powerful than
// it is.
func IsReadScope(p string) bool {
	return strings.HasSuffix(p, ":read") || strings.HasSuffix(p, ":view")
}

// IsViewOnly reports whether p only lets its holder see data: a read scope
// (IsReadScope) that does not read secrets. Approving, applying fixes,
// revealing masked values, managing people and roles, and every other act
// are not view-only. The role editor's "All read" selects exactly these
// permissions and counts every other one as a change; the API sends the
// classification with each permission (view_only) so the web never guesses
// it from the permission's name.
func IsViewOnly(p string) bool {
	return IsReadScope(p) && !slices.Contains(secretPerms, Permission(p))
}
