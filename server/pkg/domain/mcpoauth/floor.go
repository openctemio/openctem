package mcpoauth

import "github.com/openctemio/openctem/server/pkg/domain/aiact"

// NeverOverMCP reports whether perm is outside what a connection may ever
// carry, whatever scopes exist or an organization allows: administration,
// approvals, secrets, and a permission nobody placed. The table is
// aiact's, so what an AI may do is decided in one place.
func NeverOverMCP(perm string) bool { return !aiact.MayCarry(perm) }
