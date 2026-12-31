// Package permission defines granular permissions for resource-based authorization.
//
// Permission naming convention follows hierarchical pattern:
//
//	{module}:{subfeature}:{action}
//
// Examples:
//   - integrations:scm:read (read SCM connections)
//   - assets:groups:write (manage asset groups)
//   - team:roles:assign (assign roles to users)
//
// For simpler permissions without subfeatures:
//
//	{module}:{action}
//
// Examples:
//   - dashboard:read
//   - assets:read
package permission

import "github.com/openctemio/openctem/server/pkg/domain/aiperm"

import "slices"

// Permission represents a granular permission for a specific action on a resource.
type Permission string

// String returns the string representation of the permission.
func (p Permission) String() string {
	return string(p)
}

// =============================================================================
// CORE MODULES
// =============================================================================

const (
	// Dashboard permissions
	DashboardRead Permission = "dashboard:read"
	// DashboardsOrgView shows organization dashboards: organization-wide
	// numbers and the names in their lists, whatever the viewer's own data
	// scope (docs/architecture/dashboards.md). It replaced
	// dashboard:aggregate (migration dashboard_ownership) and is treated as
	// full-data grade: a role holding it is privileged (privileged.go).
	DashboardsOrgView Permission = "dashboards:org:view"
	// DashboardsOrgManage creates, edits, orders and deletes organization
	// dashboards and sets their default, audience and refresh schedule.
	DashboardsOrgManage Permission = "dashboards:org:manage"

	// Audit log permissions
	AuditRead Permission = "audit:read"

	// Settings permissions (settings:*)
	SettingsRead  Permission = "settings:read"
	SettingsWrite Permission = "settings:write"
)

// =============================================================================
// ASSETS MODULE
// =============================================================================

const (
	// Asset permissions (top-level)
	AssetsRead   Permission = "assets:read"
	AssetsWrite  Permission = "assets:write"
	AssetsDelete Permission = "assets:delete"

	// Asset import/export
	AssetsImport Permission = "assets:import"
	AssetsExport Permission = "assets:export"

	// Asset Groups permissions (assets:groups:*)
	AssetGroupsRead   Permission = "assets:groups:read"
	AssetGroupsWrite  Permission = "assets:groups:write"
	AssetGroupsDelete Permission = "assets:groups:delete"

	// Component permissions (assets:components:*)
	// Note: Components (SBOM) is a separate module with its own permissions
	ComponentsRead  Permission = "assets:components:read"
	ComponentsWrite Permission = "assets:components:write"

	// Note: Repositories and Branches use general assets:* permissions
	// as they are just asset types, not separate security boundaries
)

// =============================================================================
// FINDINGS MODULE
// =============================================================================

const (
	// Finding permissions (findings:*)
	FindingsRead       Permission = "findings:read"
	FindingsWrite      Permission = "findings:write"
	FindingsDelete     Permission = "findings:delete"
	FindingsAssign     Permission = "findings:assign"
	FindingsTriage     Permission = "findings:triage"
	FindingsStatus     Permission = "findings:status"
	FindingsExport     Permission = "findings:export"
	FindingsBulkUpdate Permission = "findings:bulk_update"
	FindingsApprove    Permission = "findings:approve"
	FindingsFixApply   Permission = "findings:fix_apply" // in_progress → fix_applied (dev/owner action)
	FindingsVerify     Permission = "findings:verify"    // fix_applied → resolved (security/scanner action)
	// FindingsRequest: ask security for a decision on a finding (false
	// positive, risk acceptance) without any right to edit the finding or to
	// decide. findings:write includes it on every route.
	FindingsRequest Permission = "findings:request"
	// FindingsComment: comment on a finding and react to comments. Split
	// from findings:write so a person can discuss a finding without the
	// other writes (migration 001534).
	FindingsComment Permission = "findings:comment"
	// FindingsSeverity: change a finding's severity or classification. Split
	// from findings:write so whoever fixes a finding need not be able to
	// re-score it (migration 001534).
	FindingsSeverity Permission = "findings:severity"
	// FindingsSourcesRetire: stop using an import source (block its data,
	// archive the findings only it reported) and use it again
	// (docs/architecture/source-retirement.md). Owner and administrator.
	FindingsSourcesRetire Permission = "findings:sources:retire"

	// Exposure permissions (findings:exposures:*)
	ExposuresRead   Permission = "findings:exposures:read"
	ExposuresWrite  Permission = "findings:exposures:write"
	ExposuresDelete Permission = "findings:exposures:delete"
	ExposuresTriage Permission = "findings:exposures:triage"

	// Suppression permissions (findings:suppressions:*)
	SuppressionsRead    Permission = "findings:suppressions:read"
	SuppressionsWrite   Permission = "findings:suppressions:write"
	SuppressionsDelete  Permission = "findings:suppressions:delete"
	SuppressionsApprove Permission = "findings:suppressions:approve"

	// FindingsLifecyclesWrite manages the organization's finding lifecycles:
	// sub-statuses and lifecycle schemes (RFC-110). Reading them needs
	// findings:read; publishing also needs a recent sign-in (step-up).
	FindingsLifecyclesWrite Permission = "findings:lifecycles:write"

	// FindingsRetestChecksWrite attaches, changes and removes a finding's
	// retest check (docs/architecture/finding-retest-checks.md). Reading it
	// needs findings:read; approving an intrusive check needs scope:approve.
	FindingsRetestChecksWrite Permission = "findings:retest_checks:write"

	// FindingsViewsShare shares a saved list view with the whole
	// organization (docs/architecture/vulnerability-page.md, saved views).
	// Sharing with one of the caller's groups needs only the page's read
	// permission; a view always runs as the person using it.
	FindingsViewsShare Permission = "findings:views:share"

	// Vulnerability permissions (findings:vulnerabilities:*)
	VulnerabilitiesRead Permission = "findings:vulnerabilities:read"

	// Credential leak permissions (findings:credentials:*)
	CredentialsRead  Permission = "findings:credentials:read"
	CredentialsWrite Permission = "findings:credentials:write"
	// CredentialsReveal returns a leaked credential's plaintext secret. Read
	// returns only a mask and a fingerprint; every reveal is audited.
	CredentialsReveal Permission = "findings:credentials:reveal"
	// EvidenceReveal returns the plaintext of secret values masked out of a
	// finding's evidence (request headers, cookies, tokens). Needs step-up;
	// every reveal is audited and shown on the finding's timeline.
	EvidenceReveal Permission = "findings:evidence:reveal"

	// Remediation permissions (findings:remediation:*)
	RemediationRead  Permission = "findings:remediation:read"
	RemediationWrite Permission = "findings:remediation:write"

	// Automation permissions (RFC-125 D7). Read: automations, runs,
	// versions, trace. Write: drafts, preview, validate, manual runs (as the
	// caller). Publish: go live (with step-up for elevated rules and a second
	// publisher for high-risk ones), approve another person's version, roll
	// back, change mode, switch on or off, delete, resume a paused run.
	AutomationsRead    Permission = "automations:read"
	AutomationsWrite   Permission = "automations:write"
	AutomationsPublish Permission = "automations:publish"
)

// =============================================================================
// SCANS MODULE
// =============================================================================

const (
	// Scan permissions (scans:*)
	ScansRead    Permission = "scans:read"
	ScansWrite   Permission = "scans:write"
	ScansDelete  Permission = "scans:delete"
	ScansExecute Permission = "scans:execute"
	// ScansApprove approves or rejects scan approval requests and starts
	// emergency runs (RFC-073). Owners and administrators by default.
	ScansApprove Permission = "scans:approve"

	// Scan Profile permissions (scans:profiles:*)
	ScanProfilesRead   Permission = "scans:profiles:read"
	ScanProfilesWrite  Permission = "scans:profiles:write"
	ScanProfilesDelete Permission = "scans:profiles:delete"

	// Rule source permissions (scans:sources:*). Approve promotes, rejects
	// and rolls back snapshots (docs/architecture/content-sources.md).
	ContentSourcesRead    Permission = "scans:sources:read"
	ContentSourcesWrite   Permission = "scans:sources:write"
	ContentSourcesDelete  Permission = "scans:sources:delete"
	ContentSourcesApprove Permission = "scans:sources:approve"

	// Tool Registry permissions (scans:tools:*)
	ToolsRead   Permission = "scans:tools:read"
	ToolsWrite  Permission = "scans:tools:write"
	ToolsDelete Permission = "scans:tools:delete"

	// Tenant Tool Config permissions (scans:tenant_tools:*)
	TenantToolsRead  Permission = "scans:tenant_tools:read"
	TenantToolsWrite Permission = "scans:tenant_tools:write"

	// Scanner Template permissions (scans:templates:*)
	ScannerTemplatesRead   Permission = "scans:templates:read"
	ScannerTemplatesWrite  Permission = "scans:templates:write"
	ScannerTemplatesDelete Permission = "scans:templates:delete"

	// Content pack permissions (scans:content:*, RFC-061)
	ContentPacksRead  Permission = "scans:content:read"
	ContentPacksWrite Permission = "scans:content:write"

	// Content catalog permissions (content:*, RFC-099): browse, install
	// (install, update, pin, roll back, uninstall, approve others'
	// requests) and publish the organization's private packages.
	ContentRead    Permission = "content:read"
	ContentInstall Permission = "content:install"
	ContentPublish Permission = "content:publish"

	// Secret Store permissions (scans:secret_store:*)
	SecretStoreRead   Permission = "scans:secret_store:read"
	SecretStoreWrite  Permission = "scans:secret_store:write"
	SecretStoreDelete Permission = "scans:secret_store:delete"

	// CI runs, CI trust configurations and the CI gate (scans:ci:*,
	// RFC-051). Write (trust configurations, CI settings and code host
	// connections, which issue or admit upload credentials) is admin-only.
	// Policy (gate policies and coverage expectations) and override
	// (break-glass, with step-up) can be delegated to a custom role.
	CIRead Permission = "scans:ci:read"
	// CIRunsRead reads the CI runs of the repositories in the holder's data
	// scope and their verdict, nothing about how CI is connected or judged
	// (handler/ci_run_narrow.go). CIRead covers it (Covers).
	CIRunsRead Permission = "scans:ci:runs:read"
	CIWrite    Permission = "scans:ci:write"
	CIPolicy   Permission = "scans:ci:policy"
	CIOverride Permission = "scans:ci:override"

	// ScanWindowsManage creates, edits and deletes scan window policies
	// (RFC-067): when scans may touch which targets.
	ScanWindowsManage Permission = "scans:windows:manage"
	// ScanWindowsOverride suspends scan window policies for a short time,
	// with a fresh authenticator code and a reason (audited, notified).
	// Program testing windows are never suspended.
	ScanWindowsOverride Permission = "scans:windows:override"
)

// =============================================================================
// AGENTS MODULE
// =============================================================================

const (
	// Sensor permissions (sensors:*)
	SensorsRead   Permission = "sensors:read"
	SensorsWrite  Permission = "sensors:write"
	SensorsDelete Permission = "sensors:delete"

	// Command permissions (sensors:commands:*)
	CommandsRead  Permission = "sensors:commands:read"
	CommandsWrite Permission = "sensors:commands:write"

	// Scan zone permissions (sensors:zones:*, RFC-023 D16). Write covers
	// creating/editing zones and assigning sensors to them.
	ScanZonesRead   Permission = "sensors:zones:read"
	ScanZonesWrite  Permission = "sensors:zones:write"
	ScanZonesDelete Permission = "sensors:zones:delete"

	// Proxy pools for scan traffic (sensors:egress:*, RFC-034). Write
	// covers pools, their credentials and the network path of sensors.
	SensorEgressRead   Permission = "sensors:egress:read"
	SensorEgressWrite  Permission = "sensors:egress:write"
	SensorEgressDelete Permission = "sensors:egress:delete"

	// Pairing and per-sensor grants (RFC-052). Pair: look up a pairing
	// code, create a pairing code for a new sensor, deny a request. Approve: bind a sensor key to
	// the organization (with step-up). GrantNarrow / GrantWiden: narrow or
	// widen a sensor's grant and demote or promote its trust level. Revoke:
	// revoke a sensor or one of its keys.
	SensorsPair        Permission = "sensors:pair"
	SensorsApprove     Permission = "sensors:approve"
	SensorsGrantNarrow Permission = "sensors:grant:narrow"
	SensorsGrantWiden  Permission = "sensors:grant:widen"
	SensorsRevoke      Permission = "sensors:revoke"
)

// =============================================================================
// TEAM MODULE (Access Control)
// =============================================================================

const (
	// Team settings permissions (team:*)
	TeamRead   Permission = "team:read"
	TeamUpdate Permission = "team:update"
	TeamDelete Permission = "team:delete"

	// Member management permissions (team:members:*)
	MembersRead   Permission = "team:members:read"
	MembersInvite Permission = "team:members:invite"
	MembersWrite  Permission = "team:members:write"

	// ServiceAccountsManage creates and deletes service accounts and mints and
	// deletes their API keys (organization-owned integration identities and
	// their credentials). Owners and administrators hold it; a custom role
	// may carry it.
	ServiceAccountsManage Permission = "service_accounts:manage"

	// Group permissions (team:groups:*)
	GroupsRead    Permission = "team:groups:read"
	GroupsWrite   Permission = "team:groups:write"
	GroupsDelete  Permission = "team:groups:delete"
	GroupsMembers Permission = "team:groups:members"
	GroupsAssets  Permission = "team:groups:assets"

	// Role permissions (team:roles:*)
	RolesRead   Permission = "team:roles:read"
	RolesWrite  Permission = "team:roles:write"
	RolesDelete Permission = "team:roles:delete"
	RolesAssign Permission = "team:roles:assign"

	// Assignment Rules permissions (team:assignment_rules:*)
	AssignmentRulesRead   Permission = "team:assignment_rules:read"
	AssignmentRulesWrite  Permission = "team:assignment_rules:write"
	AssignmentRulesDelete Permission = "team:assignment_rules:delete"
)

// =============================================================================
// INTEGRATIONS MODULE
// =============================================================================

const (
	// Integration permissions (integrations:*)
	IntegrationsRead   Permission = "integrations:read"
	IntegrationsManage Permission = "integrations:manage"

	// SCM Connection permissions (integrations:scm:*)
	SCMConnectionsRead   Permission = "integrations:scm:read"
	SCMConnectionsWrite  Permission = "integrations:scm:write"
	SCMConnectionsDelete Permission = "integrations:scm:delete"

	// Notification permissions (integrations:notifications:*)
	NotificationsRead   Permission = "integrations:notifications:read"
	NotificationsWrite  Permission = "integrations:notifications:write"
	NotificationsDelete Permission = "integrations:notifications:delete"

	// API Keys permissions (integrations:api_keys:*)
	APIKeysRead   Permission = "integrations:api_keys:read"
	APIKeysWrite  Permission = "integrations:api_keys:write"
	APIKeysDelete Permission = "integrations:api_keys:delete"

	// Scan workflow permissions (scans:workflows:*): the graph of steps a Scan runs
	ScanWorkflowsRead   Permission = "scans:workflows:read"
	ScanWorkflowsWrite  Permission = "scans:workflows:write"
	ScanWorkflowsDelete Permission = "scans:workflows:delete"
)

// =============================================================================
// SETTINGS MODULE
// =============================================================================

const (

	// SLA permissions (settings:sla:*)
	SLARead   Permission = "settings:sla:read"
	SLAWrite  Permission = "settings:sla:write"
	SLADelete Permission = "settings:sla:delete"
)

// =============================================================================
// ATTACK SURFACE MODULE (CTEM Scoping)
// =============================================================================

const (
	// Scope permissions (attack_surface:scope:*)
	ScopeRead   Permission = "attack_surface:scope:read"
	ScopeWrite  Permission = "attack_surface:scope:write"
	ScopeDelete Permission = "attack_surface:scope:delete"
	// ScopeExclusionsApprove approves or rejects a pending scope exclusion.
	// An exclusion suppresses scanning, so scope:write only requests one;
	// owners and admins hold this by default.
	ScopeExclusionsApprove Permission = "attack_surface:scope:exclusions:approve"
	// ScopeApprove creates effective scope entries and approves or rejects
	// scope requests and widenings (RFC-054). Without it, scope:write only
	// requests a one-off entry; owners and admins hold it by default.
	ScopeApprove Permission = "attack_surface:scope:approve"

	// ProgramsRead views bug-bounty programs; ProgramsWrite imports,
	// re-imports, pauses, resumes and ends them and attests to their terms
	// (RFC-065). Neither widens the organization's own scope.
	ProgramsRead  Permission = "attack_surface:programs:read"
	ProgramsWrite Permission = "attack_surface:programs:write"

	// AttackPathsRead reads the computed attack routes: attack-path scores
	// and detail, exposure chains and threat models (and the MCP exposure
	// chains tool). assets:read alone shows the inventory and its
	// structural relationships, never the ranked route to compromise.
	AttackPathsRead Permission = "attack_surface:paths:read"
)

// =============================================================================
// VALIDATION MODULE (CTEM)
// =============================================================================

const (
	// Pentest/validation permissions (validation:*): the module-wide gate
	// of pentest, simulations and control tests.
	PentestRead  Permission = "validation:read"
	PentestWrite Permission = "validation:write"

	// Granular pentest permissions (pentest:*)
	PentestCampaignsRead   Permission = "pentest:campaigns:read"
	PentestCampaignsWrite  Permission = "pentest:campaigns:write"
	PentestCampaignsDelete Permission = "pentest:campaigns:delete"
	PentestFindingsRead    Permission = "pentest:findings:read"
	PentestFindingsWrite   Permission = "pentest:findings:write"
	PentestFindingsDelete  Permission = "pentest:findings:delete"
	PentestRetestsRead     Permission = "pentest:retests:read"
	PentestRetestsWrite    Permission = "pentest:retests:write"
	PentestTemplatesRead   Permission = "pentest:templates:read"
	PentestTemplatesWrite  Permission = "pentest:templates:write"
	PentestReportsWrite    Permission = "pentest:reports:write"
	// PentestChecklistsManage creates, imports, edits and archives the
	// organization's methodology checklist templates (RFC-087). Testers use
	// templates with campaign permissions; this is the pentest manager's.
	PentestChecklistsManage Permission = "pentest:checklists:manage"
)

// =============================================================================
// COMPLIANCE MODULE
// =============================================================================

const (
	ComplianceFrameworksRead   Permission = "compliance:frameworks:read"
	ComplianceAssessmentsRead  Permission = "compliance:assessments:read"
	ComplianceAssessmentsWrite Permission = "compliance:assessments:write"
	ComplianceMappingsRead     Permission = "compliance:mappings:read"
	ComplianceMappingsWrite    Permission = "compliance:mappings:write"
)

// =============================================================================
// REPORTS MODULE
// =============================================================================

const (
	// Report permissions (reports:*)
	ReportsRead  Permission = "reports:read"
	ReportsWrite Permission = "reports:write"
	// ReportsManage pauses, resumes and deletes report schedules other
	// members created and shows their recipients. Without it a member changes
	// only the schedules they created (owners and admins hold it).
	ReportsManage Permission = "reports:manage"
)

// =============================================================================
// THREAT INTELLIGENCE MODULE
// =============================================================================

const (
	// Threat Intel permissions (threat_intel:*)
	ThreatIntelRead  Permission = "threat_intel:read"
	ThreatIntelWrite Permission = "threat_intel:write"
)

// =============================================================================
// CTEM (Continuous Threat Exposure Management) MODULE
// RFC-004 + RFC-005 features
// =============================================================================

const (
	// CTEM Cycles — time-boxed assessment periods (RFC-005 Gap 3)
	CTEMCyclesRead  Permission = "ctem:cycles:read"
	CTEMCyclesWrite Permission = "ctem:cycles:write"

	// Attacker Profiles — threat model profiles (RFC-005 Gap 9)
	AttackerProfilesRead  Permission = "ctem:attacker_profiles:read"
	AttackerProfilesWrite Permission = "ctem:attacker_profiles:write"

	// Business Services — business capability mapping (Phase 3)
	BusinessServicesRead  Permission = "ctem:business_services:read"
	BusinessServicesWrite Permission = "ctem:business_services:write"

	// Compensating Controls — risk-mitigating controls (RFC-005 Gap 6)
	CompensatingControlsRead  Permission = "ctem:compensating_controls:read"
	CompensatingControlsWrite Permission = "ctem:compensating_controls:write"

	// Priority Override Rules — per-tenant classification rules (RFC-004)
	PriorityRulesRead  Permission = "ctem:priority_rules:read"
	PriorityRulesWrite Permission = "ctem:priority_rules:write"

	// Verification Checklist — finding closure criteria (RFC-005 Gap 8)
	VerificationChecklistsRead  Permission = "ctem:verification_checklists:read"
	VerificationChecklistsWrite Permission = "ctem:verification_checklists:write"
)

// =============================================================================
// AI TRIAGE MODULE
// =============================================================================

const (
	// AI permissions (ai:*). The database still holds the earlier names
	// (pkg/domain/aiperm).
	AITriageRead    Permission = "ai:runs:read"
	AITriageTrigger Permission = "ai:work:assign"
	// AIWorkTake lets an AI agent the person connected take the work that person
	// gives it. The person agrees to the kinds of work on the connection first.
	AIWorkTake Permission = "ai:work:assign_own"

	// AIKnowledgeRead views the knowledge sources AI agents may retrieve
	// (names, state, counts; never the text).
	AIKnowledgeRead Permission = "ai:knowledge:read"
	// AIKnowledgeManage adds, approves, rejects, disables and deletes
	// knowledge, and previews what an AI agent would retrieve. AI agents
	// never hold it.
	AIKnowledgeManage Permission = "ai:knowledge:manage"

	// Managing AI (docs/specs/ai-rights.md). Only people hold these (PersonOnly).
	// AISettingsRead sees how AI is set up, never the key of the provider.
	AISettingsRead Permission = "ai:settings:read"
	// AISettingsLimit pauses AI, turns parts of it off and lowers limits. What
	// loosens stays with owners and administrators.
	AISettingsLimit Permission = "ai:settings:limit"
	// AIAccessManage changes the list of who can use AI, up to the level its
	// holder has on it, never for themselves.
	AIAccessManage Permission = "ai:access:manage"
	// AIConnectionsManage sees, ends and narrows the AI connections of everyone.
	AIConnectionsManage Permission = "ai:connections:manage"
)

// AllPermissions returns all defined permissions.
// Useful for validation and documentation.
func AllPermissions() []Permission {
	return []Permission{
		// Core
		DashboardRead, DashboardsOrgView, DashboardsOrgManage,
		AuditRead,
		SettingsRead, SettingsWrite,

		// Assets module
		AssetsRead, AssetsWrite, AssetsDelete, AssetsImport, AssetsExport,
		AssetGroupsRead, AssetGroupsWrite, AssetGroupsDelete,
		ComponentsRead, ComponentsWrite,

		// Findings module
		FindingsRead, FindingsWrite, FindingsDelete,
		FindingsAssign, FindingsTriage, FindingsStatus, FindingsExport, FindingsBulkUpdate, FindingsApprove,
		FindingsFixApply, FindingsRequest, FindingsVerify, FindingsComment, FindingsSeverity, FindingsSourcesRetire,
		ExposuresRead, ExposuresWrite, ExposuresDelete, ExposuresTriage,
		SuppressionsRead, SuppressionsWrite, SuppressionsDelete, SuppressionsApprove,
		FindingsLifecyclesWrite, FindingsRetestChecksWrite, FindingsViewsShare,
		VulnerabilitiesRead,
		CredentialsRead, CredentialsWrite, CredentialsReveal, EvidenceReveal,
		RemediationRead, RemediationWrite,
		AutomationsRead, AutomationsWrite, AutomationsPublish,

		// Scans module
		ScansRead, ScansWrite, ScansDelete, ScansExecute, ScansApprove,
		ScanProfilesRead, ScanProfilesWrite, ScanProfilesDelete,
		ContentSourcesRead, ContentSourcesWrite, ContentSourcesDelete, ContentSourcesApprove,
		ToolsRead, ToolsWrite, ToolsDelete,
		TenantToolsRead, TenantToolsWrite,
		ScannerTemplatesRead, ScannerTemplatesWrite, ScannerTemplatesDelete,
		ContentPacksRead, ContentPacksWrite,
		SecretStoreRead, SecretStoreWrite, SecretStoreDelete,
		CIRead, CIRunsRead, CIWrite, CIPolicy, CIOverride,
		ScanWindowsManage, ScanWindowsOverride,

		// Content catalog
		ContentRead, ContentInstall, ContentPublish,

		// Sensors module
		SensorsRead, SensorsWrite, SensorsDelete,
		CommandsRead, CommandsWrite,
		ScanZonesRead, ScanZonesWrite, ScanZonesDelete,
		SensorEgressRead, SensorEgressWrite, SensorEgressDelete,
		SensorsPair, SensorsApprove, SensorsGrantNarrow, SensorsGrantWiden, SensorsRevoke,

		// Team module
		TeamRead, TeamUpdate, TeamDelete,
		MembersRead, MembersInvite, MembersWrite, ServiceAccountsManage,
		GroupsRead, GroupsWrite, GroupsDelete, GroupsMembers, GroupsAssets,
		RolesRead, RolesWrite, RolesDelete, RolesAssign,
		AssignmentRulesRead, AssignmentRulesWrite, AssignmentRulesDelete,

		// Integrations module
		IntegrationsRead, IntegrationsManage,
		SCMConnectionsRead, SCMConnectionsWrite, SCMConnectionsDelete,
		NotificationsRead, NotificationsWrite, NotificationsDelete,
		APIKeysRead, APIKeysWrite, APIKeysDelete,
		ScanWorkflowsRead, ScanWorkflowsWrite, ScanWorkflowsDelete,

		// Settings module
		SLARead, SLAWrite, SLADelete,

		// Attack Surface module
		ScopeRead, ScopeWrite, ScopeDelete, ScopeExclusionsApprove, ScopeApprove,
		ProgramsRead, ProgramsWrite, AttackPathsRead,

		// Validation module (legacy)
		PentestRead, PentestWrite,

		// Pentest module (granular)
		PentestCampaignsRead, PentestCampaignsWrite, PentestCampaignsDelete,
		PentestFindingsRead, PentestFindingsWrite, PentestFindingsDelete,
		PentestRetestsRead, PentestRetestsWrite,
		PentestTemplatesRead, PentestTemplatesWrite,
		PentestReportsWrite, PentestChecklistsManage,

		// Compliance module
		ComplianceFrameworksRead,
		ComplianceAssessmentsRead, ComplianceAssessmentsWrite,
		ComplianceMappingsRead, ComplianceMappingsWrite,

		// Reports module
		ReportsRead, ReportsWrite, ReportsManage,

		// Threat Intel module
		ThreatIntelRead, ThreatIntelWrite,

		// AI Triage module
		AITriageRead, AITriageTrigger, AIWorkTake,
		AIKnowledgeRead, AIKnowledgeManage,
		AISettingsRead, AISettingsLimit, AIAccessManage, AIConnectionsManage,

		// CTEM module (RFC-004 + RFC-005)
		CTEMCyclesRead, CTEMCyclesWrite,
		AttackerProfilesRead, AttackerProfilesWrite,
		BusinessServicesRead, BusinessServicesWrite,
		CompensatingControlsRead, CompensatingControlsWrite,
		PriorityRulesRead, PriorityRulesWrite,
		VerificationChecklistsRead, VerificationChecklistsWrite,
	}
}

// IsValid checks if the permission is a known permission.
func (p Permission) IsValid() bool {
	return slices.Contains(AllPermissions(), p)
}

// ParsePermission parses a string to a Permission.
func ParsePermission(s string) (Permission, bool) {
	p := Permission(aiperm.Canonical(s))
	return p, p.IsValid()
}

// ToStrings converts a slice of Permissions to a slice of strings.
func ToStrings(perms []Permission) []string {
	result := make([]string, len(perms))
	for i, p := range perms {
		result[i] = p.String()
	}
	return result
}

// FromStrings converts a slice of strings to a slice of Permissions.
// Invalid permissions are skipped.
func FromStrings(strs []string) []Permission {
	result := make([]Permission, 0, len(strs))
	for _, s := range strs {
		if p, ok := ParsePermission(s); ok {
			result = append(result, p)
		}
	}
	return result
}

// Contains checks if a permission slice contains a specific permission.
func Contains(perms []Permission, target Permission) bool {
	return slices.Contains(perms, target)
}

// ContainsAny checks if a permission slice contains any of the target permissions.
func ContainsAny(perms []Permission, targets ...Permission) bool {
	for _, target := range targets {
		if Contains(perms, target) {
			return true
		}
	}
	return false
}

// ContainsAll checks if a permission slice contains all of the target permissions.
func ContainsAll(perms []Permission, targets ...Permission) bool {
	for _, target := range targets {
		if !Contains(perms, target) {
			return false
		}
	}
	return true
}
