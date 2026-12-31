package aiact

import "github.com/openctemio/openctem/server/pkg/domain/aiperm"

import "slices"

// permissionsOf puts every permission of the product in exactly one group. A
// new permission needs a line here (TestEveryPermissionHasOneGroup).
var permissionsOf = map[Group][]string{ //nolint:gochecknoglobals // fixed table
	GroupReadFindings: {
		"ai:knowledge:read",
		"ai:runs:read",
		"dashboard:read",
		"findings:exposures:read",
		"findings:read",
		"findings:remediation:read",
		"findings:vulnerabilities:read",
		"reports:read",
		"threat_intel:read",
	},
	GroupReadAssets: {
		"assets:components:read",
		"assets:groups:read",
		"assets:read",
		"attack_surface:paths:read",
		"attack_surface:programs:read",
		"attack_surface:scope:read",
		"ctem:attacker_profiles:read",
		"ctem:business_services:read",
		"ctem:compensating_controls:read",
		"ctem:cycles:read",
		"ctem:priority_rules:read",
		"ctem:verification_checklists:read",
	},
	GroupReadScans: {
		"scans:ci:read",
		"scans:read",
		"sensors:read",
		"validation:read",
	},
	GroupReadCompliance: {
		"compliance:assessments:read",
		"compliance:frameworks:read",
		"compliance:mappings:read",
	},
	GroupReadPentest: {
		"pentest:campaigns:read",
		"pentest:findings:read",
		"pentest:retests:read",
		"pentest:templates:read",
	},
	GroupComment: {
		"findings:comment",
	},
	// Work a person gave their own AI agent (docs/specs/agent-work.md). A kind
	// of its own: switching comments off does not end it.
	GroupTakeWork: {
		"ai:work:assign_own",
	},
	GroupFix: {
		"findings:fix_apply",
	},
	GroupRequest: {
		"findings:request",
		"findings:write",
	},
	GroupAssign: {
		"findings:assign",
	},
	GroupStatus: {
		"findings:severity",
		"findings:status",
		"findings:triage",
	},
	GroupTasks: {
		"findings:remediation:write",
		"ai:work:assign",
	},
	GroupPentestResult: {
		"pentest:campaigns:write",
		"pentest:reports:write",
		"pentest:retests:write",
		"pentest:templates:write",
	},
	GroupPentestDraft: {
		"pentest:findings:write",
	},
	GroupAssets: {
		"assets:components:write",
		"assets:import",
		"assets:write",
		"attack_surface:programs:write",
		"compliance:assessments:write",
		"compliance:mappings:write",
		"ctem:attacker_profiles:write",
		"ctem:business_services:write",
		"ctem:compensating_controls:write",
		"ctem:cycles:write",
		"ctem:verification_checklists:write",
		"findings:exposures:triage",
		"findings:exposures:write",
		"findings:retest_checks:write",
		"reports:write",
		"threat_intel:write",
		"validation:write",
	},
	GroupScans: {
		"scans:execute",
		"scans:write",
	},
	GroupBulk: {
		"findings:bulk_update",
	},
	GroupExport: {
		"assets:export",
		"findings:export",
		"reports:manage",
	},
	GroupDelete: {
		"assets:delete",
		"assets:groups:delete",
		"findings:delete",
		"findings:exposures:delete",
		"pentest:campaigns:delete",
		"pentest:findings:delete",
		"scans:delete",
	},
	GroupDecide: {
		"attack_surface:scope:approve",
		"attack_surface:scope:exclusions:approve",
		"automations:publish",
		"content:publish",
		"findings:approve",
		"findings:suppressions:approve",
		"findings:verify",
		"scans:approve",
		"scans:ci:override",
		"scans:sources:approve",
		"scans:windows:override",
		"sensors:approve",
	},
	GroupSecrets: {
		"findings:credentials:read",
		"findings:credentials:reveal",
		"findings:credentials:write",
		"findings:evidence:reveal",
	},
	GroupAdmin: {
		"dashboards:org:view",
		"findings:views:share",
		"ai:knowledge:manage",
		"ai:settings:read",
		"ai:settings:limit",
		"ai:access:manage",
		"ai:connections:manage",
		"assets:groups:write",
		"attack_surface:scope:delete",
		"attack_surface:scope:write",
		"audit:read",
		"automations:read",
		"automations:write",
		"content:install",
		"content:read",
		"ctem:priority_rules:write",
		"dashboards:org:manage",
		"findings:lifecycles:write",
		"findings:sources:retire",
		"findings:suppressions:delete",
		"findings:suppressions:read",
		"findings:suppressions:write",
		"integrations:api_keys:delete",
		"integrations:api_keys:read",
		"integrations:api_keys:write",
		"integrations:manage",
		"integrations:notifications:delete",
		"integrations:notifications:read",
		"integrations:notifications:write",
		"integrations:read",
		"integrations:scm:delete",
		"integrations:scm:read",
		"integrations:scm:write",
		"pentest:checklists:manage",
		"scans:ci:policy",
		"scans:ci:runs:read",
		"scans:ci:write",
		"scans:content:read",
		"scans:content:write",
		"scans:profiles:delete",
		"scans:profiles:read",
		"scans:profiles:write",
		"scans:secret_store:delete",
		"scans:secret_store:read",
		"scans:secret_store:write",
		"scans:sources:delete",
		"scans:sources:read",
		"scans:sources:write",
		"scans:templates:delete",
		"scans:templates:read",
		"scans:templates:write",
		"scans:tenant_tools:read",
		"scans:tenant_tools:write",
		"scans:tools:delete",
		"scans:tools:read",
		"scans:tools:write",
		"scans:windows:manage",
		"scans:workflows:delete",
		"scans:workflows:read",
		"scans:workflows:write",
		"sensors:commands:read",
		"sensors:commands:write",
		"sensors:delete",
		"sensors:egress:delete",
		"sensors:egress:read",
		"sensors:egress:write",
		"sensors:grant:narrow",
		"sensors:grant:widen",
		"sensors:pair",
		"sensors:revoke",
		"sensors:write",
		"sensors:zones:delete",
		"sensors:zones:read",
		"sensors:zones:write",
		"service_accounts:manage",
		"settings:read",
		"settings:sla:delete",
		"settings:sla:read",
		"settings:sla:write",
		"settings:write",
		"team:assignment_rules:delete",
		"team:assignment_rules:read",
		"team:assignment_rules:write",
		"team:delete",
		"team:groups:assets",
		"team:groups:delete",
		"team:groups:members",
		"team:groups:read",
		"team:groups:write",
		"team:members:invite",
		"team:members:read",
		"team:members:write",
		"team:read",
		"team:roles:assign",
		"team:roles:delete",
		"team:roles:read",
		"team:roles:write",
		"team:update",
	},
}

// carriedFor are permissions of a group that is never an AI's, which a
// connection still carries because one narrower act needs them. The act is
// decided as its own group; a tool that names the permission itself stays
// WayNever.
//
//   - findings:verify asks for a retest. Accepting a fix stays a person's.
//   - attack_surface:scope:write files a request to add or leave out a target.
//   - findings:credentials:read reads names and counts, never a value.
var carriedFor = map[string]Group{ //nolint:gochecknoglobals // fixed table
	"findings:verify":            GroupScans,
	"attack_surface:scope:write": GroupAssets,
	"findings:credentials:read":  GroupReadFindings,
}

// fixedList is what, when it asks, asks on our page: no change mode moves it.
// Its permissions always ask. What is never an AI's (approvals, secrets,
// administration) is listed too, so the list is whole on its own. A delete is
// on it unless its permission is named as recoverable, so a new one is on it
// until someone decides otherwise.
var fixedList = struct { //nolint:gochecknoglobals // fixed table
	groups      map[Group]bool
	permissions map[string]bool
	recoverable map[string]bool
}{
	groups: map[Group]bool{GroupExport: true, GroupDelete: true, GroupDecide: true, GroupSecrets: true, GroupAdmin: true},
	permissions: map[string]bool{
		// Each can widen what is scanned.
		"attack_surface:programs:write": true,
		"attack_surface:scope:write":    true,
	},
	recoverable: map[string]bool{"assets:delete": true},
}

// notCarried are permissions of a kind an AI may do, which no connection
// carries.
//
//   - ai:work:assign starts the organization's own AI, which spends its
//     budget. Only a signed-in person does that.
var notCarried = map[string]bool{ //nolint:gochecknoglobals // fixed table
	"ai:work:assign": true,
}

// ownScopeOnly are permissions a connection carries only through a scope made
// for them, never through a wide one: whoever allowed "work for you" did not
// allow these with it. Not the same as notCarried, which takes a permission
// from every scope.
//
//   - ai:work:assign_own takes work a person gave their own application.
var ownScopeOnly = map[string]bool{ //nolint:gochecknoglobals // fixed table
	"ai:work:assign_own": true,
}

// OwnScopeOnly reports whether no wide scope carries perm.
func OwnScopeOnly(perm string) bool { return ownScopeOnly[aiperm.Canonical(perm)] }

// MayCarry reports whether an AI application's connection may hold perm at
// all, through any scope. It grants nothing: the person must hold it, and Decide speaks for each
// act.
func MayCarry(perm string) bool {
	perm = aiperm.Canonical(perm)
	g, ok := GroupOf(perm)
	if !ok || notCarried[perm] {
		return false
	}
	_, narrow := carriedFor[perm]
	return narrow || rules[g].floor != WayNever
}

// Reads reports whether perm only reads.
func Reads(perm string) bool {
	perm = aiperm.Canonical(perm)
	g, ok := GroupOf(perm)
	if n, narrow := carriedFor[perm]; narrow {
		g = n
	}
	return ok && rules[g].reads
}

// Carried lists what the wide scopes hold, in a fixed order: the reading
// permissions, or the ones that change something. What needs its own scope is
// left out.
func Carried(reads bool) []string {
	out := []string{}
	for p := range groupOf {
		if MayCarry(p) && !ownScopeOnly[p] && Reads(p) == reads {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}
