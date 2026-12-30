// Package mcpoauth holds the OAuth 2.1 model of the MCP endpoint: the scopes
// an MCP client can be granted and the permissions each one stands for.
//
// Design: docs/rfcs/RFC-062-mcp-authorization.md.
package mcpoauth

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Scope is an OAuth scope of the MCP resource.
type Scope string

// The read scopes. Each one stands for a fixed set of permissions; a token
// can use a permission only when one of its scopes covers it AND the user
// holds it at the time of the request.
const (
	ScopeFindingsRead Scope = "mcp:findings.read"
	ScopeAssetsRead   Scope = "mcp:assets.read"
	// ScopePathsRead reads the computed attack routes (the exposure chains
	// tool): attack_surface:paths:read, never part of mcp:assets.read.
	ScopePathsRead      Scope = "mcp:paths.read"
	ScopeComplianceRead Scope = "mcp:compliance.read"
	ScopePentestRead    Scope = "mcp:pentest.read"
	// ScopeScopeRead lets the check_scope tool ask whether a target may be
	// tested. It reads the answer only; nothing here widens a scope.
	ScopeScopeRead Scope = "mcp:scope.read"
	// ScopeTasksRead reads remediation tasks. Its own scope: a connection made
	// before it existed reads nothing more until its person allows it.
	ScopeTasksRead Scope = "mcp:tasks.read"
	// ScopeFindingsComment lets a write tool add comments to findings
	// (findings:comment, never findings:severity or findings:write). Each
	// one asks the person first unless the connection runs at once
	// (Grant.AsksFirst), so the title does not promise it.
	// Never offered up front: only through an insufficient_scope challenge,
	// and only when the organization allows it.
	ScopeFindingsComment Scope = "mcp:findings.comment"
	// ScopeFindingsPropose lets a proposal tool file a false-positive or
	// accepted-risk request in the person's name (findings:write or
	// findings:request, as the REST request route; the token carries only
	// what the person holds). The request decides nothing:
	// another person approves it, never the person it was filed for. Like
	// every write scope it is only granted through an insufficient_scope
	// challenge, and only when the organization allows it.
	ScopeFindingsPropose Scope = "mcp:findings.propose"
	// ScopePentestDraft lets a proposal tool save pentest findings as drafts
	// in campaigns the person may add to (pentest:findings:write). Another
	// campaign member confirms an AI draft, never its creator.
	ScopePentestDraft Scope = "mcp:pentest.draft"
	// ScopeRead reads whatever the person may read, and nothing is kept in a
	// second list: it follows their role. Administration and secrets are left
	// out (aiact.Carried).
	ScopeRead Scope = "mcp:read"
	// ScopeWorkTake lets the application take the work its person gives it
	// (ai_work:take). It is on a connection exactly as long as the person
	// agreed to a kind of work, whether the application asked for it or not
	// (docs/specs/agent-work.md).
	ScopeWorkTake Scope = "mcp:work.take"
	// ScopeWork lets an application comment, report a fix, file and withdraw
	// their requests without asking each time. The organization decides which
	// of these still ask (docs/specs/ai-acts.md). A connection made before it
	// goes on asking until its person allows it once.
	ScopeWork Scope = "mcp:work"
	// ScopeFindingsWork lets an application work on findings for its person:
	// confirm, assign, change, group into tasks and ask for a re-check. It is
	// not part of ScopeWork, so a connection made before it existed gets
	// nothing more; deleting, approving and scanning are not on it.
	ScopeFindingsWork Scope = "mcp:findings.work"
	// ScopeWrite lets an application work for the person: whatever they may
	// change, apart from administration, approvals and secrets
	// (testdata/carried.txt pins the list). Whether an act runs at once or the
	// person confirms it first is decided for each act (aiact); scans, many at
	// once, deleting and sending data out always ask. Its own scope, so what a
	// person allowed under a narrower one never grows by itself.
	ScopeWrite Scope = "mcp:write"
)

// scopeInfo describes one scope.
type scopeInfo struct {
	perms []permission.Permission
	// title is the plain-words description shown on the consent page.
	title string
	write bool
}

// catalog is the closed list of scopes. A scope that is not here does not
// exist: it is refused at the authorization endpoint.
var catalog = map[Scope]scopeInfo{ //nolint:gochecknoglobals // fixed scope table
	ScopeFindingsRead: {
		perms: []permission.Permission{permission.FindingsRead},
		title: "Read findings, vulnerabilities, priorities and remediation groups",
	},
	ScopeRead: {
		perms: carried(true),
		title: "Read what you may read yourself, apart from administration and secrets",
	},
	ScopeAssetsRead: {
		perms: []permission.Permission{permission.AssetsRead},
		title: "Read assets",
	},
	ScopeTasksRead: {
		perms: []permission.Permission{permission.RemediationRead},
		title: "Read remediation tasks",
	},
	ScopePathsRead: {
		perms: []permission.Permission{permission.AttackPathsRead},
		title: "Read attack paths",
	},
	ScopeComplianceRead: {
		perms: []permission.Permission{permission.ComplianceFrameworksRead},
		title: "Read compliance posture",
	},
	ScopeFindingsComment: {
		perms: []permission.Permission{permission.FindingsComment},
		title: "Add comments to findings",
		write: true,
	},
	ScopeFindingsPropose: {
		perms: []permission.Permission{permission.FindingsWrite, permission.FindingsRequest},
		title: "Propose false positives and accepted risks, or withdraw a proposal; another person decides each",
		write: true,
	},
	ScopePentestDraft: {
		perms: []permission.Permission{permission.PentestFindingsWrite},
		title: "Save pentest findings as drafts, each confirmed by another campaign member",
		write: true,
	},
	ScopeWorkTake: {
		perms: []permission.Permission{permission.AIWorkTake},
		title: "Take work you give it and report back",
		write: true,
	},
	ScopeWork: {
		perms: []permission.Permission{permission.FindingsComment, permission.FindingsFixApply, permission.FindingsRequest, permission.FindingsWrite},
		title: "Comment, report fixes, file and withdraw your requests",
		write: true,
	},
	ScopeFindingsWork: {
		perms: []permission.Permission{
			permission.FindingsStatus,
			permission.FindingsAssign,
			permission.FindingsTriage,
			permission.FindingsBulkUpdate,
			permission.FindingsSeverity,
			permission.RemediationWrite,
			// Only to ask for a re-check: no tool under this scope closes a finding.
			permission.FindingsVerify,
		},
		title: "Work on findings for you: confirm, assign, change severity, create fix tasks and ask for a re-check. It asks you each time unless you allow otherwise",
		write: true,
	},
	ScopeWrite: {
		perms: carried(false),
		title: "Work for you: the changes you may make yourself, apart from administration, approvals, secrets and starting your organization's AI. Deleting, scanning, sending data out and changing many at once always wait for you",
		write: true,
	},
	ScopeScopeRead: {
		perms: []permission.Permission{permission.ScopeRead},
		title: "Check whether a target is inside your authorized testing scope, read only",
	},
	ScopePentestRead: {
		perms: []permission.Permission{
			permission.PentestCampaignsRead,
			permission.PentestFindingsRead,
			permission.PentestRetestsRead,
			permission.PentestTemplatesRead,
		},
		title: "Read pentest campaigns, findings, retests and templates",
	},
}

func carried(reads bool) []permission.Permission {
	perms := aiact.Carried(reads)
	out := make([]permission.Permission, len(perms))
	for i, p := range perms {
		out[i] = permission.Permission(p)
	}
	return out
}

// ReadScopes returns the read scopes in a fixed order. Of the write scopes only
// ScopeWrite is offered up front (OfferedScopes); the others are asked for by
// name or after an insufficient_scope challenge.
func ReadScopes() []Scope {
	out := make([]Scope, 0, len(catalog))
	for s, info := range catalog {
		if !info.write {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// OfferedScopes is what an application is offered up front: the challenge, the
// metadata documents and a browser request that names no scope. It is reading
// and ScopeWrite, because the consent page never grants more than was asked.
// SECURITY: an offer only; the person's choice, rights and the organization's
// policy decide what a connection gets. A terminal (device flow) that names no
// scope gets ReadScopes.
func OfferedScopes() []Scope {
	out := append(ReadScopes(), ScopeWrite)
	slices.Sort(out)
	return out
}

// AllScopes returns every scope, read and write, in a fixed order.
func AllScopes() []Scope {
	out := make([]Scope, 0, len(catalog))
	for s := range catalog {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Known reports whether s is a scope of the MCP resource.
func Known(s Scope) bool {
	_, ok := catalog[s]
	return ok
}

// inside lists the scopes each wide scope contains. It is written out, not derived from
// the permissions: a new scope is inside a wide one only when somebody decided so
// (TestContains_FollowsThePermissions asks for the decision).
var inside = map[Scope][]Scope{ //nolint:gochecknoglobals // fixed scope table
	ScopeRead:  {ScopeAssetsRead, ScopeComplianceRead, ScopeFindingsRead, ScopePathsRead, ScopePentestRead, ScopeScopeRead, ScopeTasksRead},
	ScopeWork:  {ScopeFindingsComment, ScopeFindingsPropose},
	ScopeWrite: {ScopeFindingsComment, ScopeFindingsPropose, ScopeFindingsWork, ScopePentestDraft, ScopeWork},
}

// Contains reports whether wide is narrow or contains it.
func Contains(wide, narrow Scope) bool {
	return Known(wide) && (wide == narrow || slices.Contains(inside[wide], narrow))
}

// Title returns the plain-words description of s, or "" for an unknown scope.
func Title(s Scope) string {
	return catalog[s].title
}

// IsWrite reports whether s allows changes.
func IsWrite(s Scope) bool {
	return catalog[s].write
}

// ParseScopes parses a space-separated OAuth scope string. Duplicates are
// dropped and the result is sorted. An unknown scope is a validation error:
// a client must not be granted, or believe it was granted, a scope that does
// not exist.
func ParseScopes(raw string) ([]Scope, error) {
	seen := map[Scope]bool{}
	out := []Scope{}
	for _, f := range strings.Fields(raw) {
		s := Scope(f)
		if !Known(s) {
			return nil, fmt.Errorf("%w: unknown scope %q", shared.ErrValidation, f)
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

// Join renders scopes as a space-separated OAuth scope string.
func Join(scopes []Scope) string {
	parts := make([]string, len(scopes))
	for i, s := range scopes {
		parts[i] = string(s)
	}
	return strings.Join(parts, " ")
}

// Permissions returns the permissions the scopes stand for, sorted and
// without duplicates. Unknown scopes contribute nothing, and what a connection
// may never carry (NeverOverMCP) is left out whatever a scope lists.
func Permissions(scopes []Scope) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range scopes {
		for _, p := range catalog[s].perms {
			if !seen[string(p)] && !NeverOverMCP(string(p)) {
				seen[string(p)] = true
				out = append(out, string(p))
			}
		}
	}
	sort.Strings(out)
	return out
}

// ScopesFor returns the scopes that cover perm (none when no scope does).
// The MCP endpoint names them in an insufficient_scope challenge.
func ScopesFor(perm string) []Scope {
	out := []Scope{}
	for s, info := range catalog {
		for _, p := range info.perms {
			if string(p) == perm {
				out = append(out, s)
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
