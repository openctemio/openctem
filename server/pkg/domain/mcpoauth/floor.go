package mcpoauth

import "strings"

// neverPrefixes are the permission families an AI assistant's connection
// never carries, whatever scopes exist or an organization allows:
// administration, credentials, sensors and what may be tested.
var neverPrefixes = []string{ //nolint:gochecknoglobals // fixed list
	"settings:", "team:", "service_accounts:", "integrations:", "sensors:", "audit:",
	"scans:profiles:", "scans:secret_store:", "findings:suppressions:", "findings:credentials:",
	"attack_surface:scope:",
}

// neverActions are the actions a connection never performs in any family.
var neverActions = []string{":delete", ":reveal", ":approve", ":manage"} //nolint:gochecknoglobals // fixed list

// NeverOverMCP reports whether perm is outside what a connection may ever
// carry. Reading the testing scope is the one exception of its family: an
// assistant may ask whether a target is in scope, never change it.
func NeverOverMCP(perm string) bool {
	if perm == "attack_surface:scope:read" {
		return false
	}
	for _, p := range neverPrefixes {
		if strings.HasPrefix(perm, p) {
			return true
		}
	}
	for _, a := range neverActions {
		if strings.HasSuffix(perm, a) {
			return true
		}
	}
	return false
}
