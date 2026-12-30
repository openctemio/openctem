// Package rolekey is the one place that knows the two built-in roles whose key
// is changing: Remediator (fixer to remediator) and Remediation lead (fix_lead
// to remediation_lead). See server/docs/specs/role-keys.md.
//
// Inside the server, and in everything another server version can read (the
// database, access tokens, the shared cache), a role has its stored key. People
// and other systems see the shown key. Both keys are understood everywhere.
package rolekey

import (
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The stored keys of the two roles.
const (
	Remediator      = "fixer"
	RemediationLead = "fix_lead"
)

// pairs are the roles with two keys: stored, shown.
var pairs = [][2]string{
	{Remediator, "remediator"},
	{RemediationLead, "remediation_lead"},
}

// Stored returns the key the server works with for either key of a role. Any
// other text is returned as it is, so an unknown key stays unknown.
func Stored(key string) string {
	for _, p := range pairs {
		if key == p[1] {
			return p[0]
		}
	}
	return key
}

// Shown returns the key people and other systems see for either key of a role.
func Shown(key string) string {
	for _, p := range pairs {
		if key == p[0] {
			return p[1]
		}
	}
	return key
}

// All returns every key of a role, for a query over rows that may hold either.
func All(key string) []string {
	if s := Stored(key); s != Shown(key) {
		return []string{s, Shown(key)}
	}
	return []string{key}
}

// ShownCounts gives counts by role their shown keys, for an answer.
func ShownCounts(byRole map[string]int) map[string]int {
	out := make(map[string]int, len(byRole))
	for role, n := range byRole {
		out[Shown(role)] += n
	}
	return out
}

// Key is a role key at an edge of the server. In a request or an answer it is
// the type of the field: JSON in gives the stored key and JSON out the shown
// one. As a scan target it gives the stored key for whichever key the row holds.
// Do not use it in tokens or cached values, nor as a map key: JSON writes a map
// key of a string type as it is (see ShownCounts).
type Key string

// MarshalText writes the shown key.
func (k Key) MarshalText() ([]byte, error) { return []byte(Shown(string(k))), nil }

// UnmarshalText reads either key.
func (k *Key) UnmarshalText(b []byte) error {
	*k = Key(Stored(string(b)))
	return nil
}

// Scan reads either key from a column; NULL is "".
func (k *Key) Scan(src any) error {
	switch v := src.(type) {
	case nil:
		*k = ""
	case string:
		*k = Key(Stored(v))
	case []byte:
		*k = Key(Stored(string(v)))
	default:
		return fmt.Errorf("%w: a role key cannot be read from %T", shared.ErrInternal, src)
	}
	return nil
}

// Into scans a role column into a plain string as its stored key.
func Into(dst *string) *Key { return (*Key)(dst) }
