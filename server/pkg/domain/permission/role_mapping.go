package permission

import "github.com/openctemio/openctem/server/pkg/domain/tenant"

// RolePermissions defines the default permissions for each role.
// This mapping can be overridden by configuration if needed.
//
// Permission hierarchy:
//   - Owner: Full access including team deletion and billing
//   - Admin: Full resource access + member management (no billing/team delete)
//   - Member: Read + Write access to resources (no delete, no member management,
//     no sensor writes, no audit log, no billing)
//   - Viewer: Read-only access to resources (no audit log, no billing)
var RolePermissions = map[tenant.Role][]Permission{
	tenant.RoleOwner: {
		// Core
		DashboardRead, DashboardsOrgView, DashboardsOrgManage,
		AuditRead,
		SettingsRead, SettingsWrite,
		// Assets
		AssetsRead, AssetsWrite, AssetsDelete, AssetsImport, AssetsExport,
		AssetGroupsRead, AssetGroupsWrite, AssetGroupsDelete,
		ComponentsRead, ComponentsWrite,
		// Findings
		FindingsRead, FindingsWrite, FindingsDelete,
		FindingsAssign, FindingsTriage, FindingsStatus, FindingsExport, FindingsBulkUpdate, FindingsApprove,
		FindingsFixApply, FindingsRequest, FindingsVerify, FindingsComment, FindingsSeverity,
		ExposuresRead, ExposuresWrite, ExposuresDelete, ExposuresTriage,
		SuppressionsRead, SuppressionsWrite, SuppressionsDelete, SuppressionsApprove,
		FindingsLifecyclesWrite, FindingsRetestChecksWrite, FindingsViewsShare,
		VulnerabilitiesRead,
		CredentialsRead, CredentialsWrite, CredentialsReveal, EvidenceReveal,
		RemediationRead, RemediationWrite,
		AutomationsRead, AutomationsWrite, AutomationsPublish,
		// Scans
		ScansRead, ScansWrite, ScansDelete, ScansExecute, ScansApprove,
		ScanProfilesRead, ScanProfilesWrite, ScanProfilesDelete,
		ContentSourcesRead, ContentSourcesWrite, ContentSourcesDelete, ContentSourcesApprove,
		ToolsRead, ToolsWrite, ToolsDelete,
		TenantToolsRead, TenantToolsWrite,
		ScannerTemplatesRead, ScannerTemplatesWrite, ScannerTemplatesDelete,
		ContentPacksRead, ContentPacksWrite,
		ContentRead, ContentInstall, ContentPublish,
		SecretStoreRead, SecretStoreWrite, SecretStoreDelete,
		CIRead, CIWrite, CIPolicy, CIOverride,
		ScanWindowsManage, ScanWindowsOverride,
		// Sensors
		SensorsRead, SensorsWrite, SensorsDelete,
		CommandsRead, CommandsWrite,
		ScanZonesRead, ScanZonesWrite, ScanZonesDelete,
		SensorEgressRead, SensorEgressWrite, SensorEgressDelete,
		SensorsPair, SensorsApprove, SensorsGrantNarrow, SensorsGrantWiden, SensorsRevoke,
		// Team
		TeamRead, TeamUpdate, TeamDelete,
		MembersRead, MembersInvite, MembersWrite, ServiceAccountsManage,
		GroupsRead, GroupsWrite, GroupsDelete, GroupsMembers, GroupsAssets,
		RolesRead, RolesWrite, RolesDelete, RolesAssign,
		AssignmentRulesRead, AssignmentRulesWrite, AssignmentRulesDelete,
		// Integrations
		IntegrationsRead, IntegrationsManage,
		SCMConnectionsRead, SCMConnectionsWrite, SCMConnectionsDelete,
		NotificationsRead, NotificationsWrite, NotificationsDelete,
		APIKeysRead, APIKeysWrite, APIKeysDelete,
		ScanWorkflowsRead, ScanWorkflowsWrite, ScanWorkflowsDelete,
		// Settings
		SLARead, SLAWrite, SLADelete,
		// Attack Surface
		ScopeRead, ScopeWrite, ScopeDelete, ScopeExclusionsApprove, ScopeApprove,
		ProgramsRead, ProgramsWrite, AttackPathsRead,
		// Validation (legacy)
		PentestRead, PentestWrite,
		// Pentest (granular - all)
		PentestCampaignsRead, PentestCampaignsWrite, PentestCampaignsDelete,
		PentestFindingsRead, PentestFindingsWrite, PentestFindingsDelete,
		PentestRetestsRead, PentestRetestsWrite,
		PentestTemplatesRead, PentestTemplatesWrite,
		PentestReportsWrite, PentestChecklistsManage,
		// Compliance (all)
		ComplianceFrameworksRead,
		ComplianceAssessmentsRead, ComplianceAssessmentsWrite,
		ComplianceMappingsRead, ComplianceMappingsWrite,
		// Reports
		ReportsRead, ReportsWrite, ReportsManage,
		// Threat Intel
		ThreatIntelRead, ThreatIntelWrite,
		// AI Triage
		AITriageRead, AITriageTrigger, AIWorkTake,
		AIKnowledgeRead, AIKnowledgeManage,
		AISettingsRead, AISettingsLimit, AIAccessManage, AIConnectionsManage,
		// Retire import sources
		FindingsSourcesRetire,
		// CTEM (RFC-004 + RFC-005)
		CTEMCyclesRead, CTEMCyclesWrite,
		AttackerProfilesRead, AttackerProfilesWrite,
		BusinessServicesRead, BusinessServicesWrite,
		CompensatingControlsRead, CompensatingControlsWrite,
		PriorityRulesRead, PriorityRulesWrite,
		VerificationChecklistsRead, VerificationChecklistsWrite,
	},

	tenant.RoleAdmin: {
		// Core
		DashboardRead, DashboardsOrgView, DashboardsOrgManage,
		AuditRead,
		SettingsRead, SettingsWrite,
		// Assets
		AssetsRead, AssetsWrite, AssetsDelete, AssetsImport, AssetsExport,
		AssetGroupsRead, AssetGroupsWrite, AssetGroupsDelete,
		ComponentsRead, ComponentsWrite,
		// Findings
		FindingsRead, FindingsWrite, FindingsDelete,
		FindingsAssign, FindingsTriage, FindingsStatus, FindingsExport, FindingsBulkUpdate, FindingsApprove,
		FindingsFixApply, FindingsRequest, FindingsVerify, FindingsComment, FindingsSeverity,
		ExposuresRead, ExposuresWrite, ExposuresDelete, ExposuresTriage,
		SuppressionsRead, SuppressionsWrite, SuppressionsDelete, SuppressionsApprove,
		FindingsLifecyclesWrite, FindingsRetestChecksWrite, FindingsViewsShare,
		VulnerabilitiesRead,
		CredentialsRead, CredentialsWrite, CredentialsReveal, EvidenceReveal,
		RemediationRead, RemediationWrite,
		AutomationsRead, AutomationsWrite, AutomationsPublish,
		// Scans
		ScansRead, ScansWrite, ScansDelete, ScansExecute, ScansApprove,
		ScanProfilesRead, ScanProfilesWrite, ScanProfilesDelete,
		ContentSourcesRead, ContentSourcesWrite, ContentSourcesDelete, ContentSourcesApprove,
		ToolsRead, ToolsWrite, ToolsDelete,
		TenantToolsRead, TenantToolsWrite,
		ScannerTemplatesRead, ScannerTemplatesWrite, ScannerTemplatesDelete,
		ContentPacksRead, ContentPacksWrite,
		ContentRead, ContentInstall, ContentPublish,
		SecretStoreRead, SecretStoreWrite, SecretStoreDelete,
		CIRead, CIWrite, CIPolicy, CIOverride,
		ScanWindowsManage, ScanWindowsOverride,
		// Sensors
		SensorsRead, SensorsWrite, SensorsDelete,
		CommandsRead, CommandsWrite,
		ScanZonesRead, ScanZonesWrite, ScanZonesDelete,
		SensorEgressRead, SensorEgressWrite, SensorEgressDelete,
		SensorsPair, SensorsApprove, SensorsGrantNarrow, SensorsGrantWiden, SensorsRevoke,
		// Team (no team:delete)
		TeamRead, TeamUpdate,
		MembersRead, MembersInvite, MembersWrite, ServiceAccountsManage,
		GroupsRead, GroupsWrite, GroupsDelete, GroupsMembers, GroupsAssets,
		RolesRead, RolesWrite, RolesDelete, RolesAssign,
		AssignmentRulesRead, AssignmentRulesWrite, AssignmentRulesDelete,
		// Integrations
		IntegrationsRead, IntegrationsManage,
		SCMConnectionsRead, SCMConnectionsWrite, SCMConnectionsDelete,
		NotificationsRead, NotificationsWrite, NotificationsDelete,
		APIKeysRead, APIKeysWrite, APIKeysDelete,
		ScanWorkflowsRead, ScanWorkflowsWrite, ScanWorkflowsDelete,
		// Settings (billing read only)
		SLARead, SLAWrite, SLADelete,
		// Attack Surface
		ScopeRead, ScopeWrite, ScopeDelete, ScopeExclusionsApprove, ScopeApprove,
		ProgramsRead, ProgramsWrite, AttackPathsRead,
		// Validation (legacy)
		PentestRead, PentestWrite,
		// Pentest (granular - all)
		PentestCampaignsRead, PentestCampaignsWrite, PentestCampaignsDelete,
		PentestFindingsRead, PentestFindingsWrite, PentestFindingsDelete,
		PentestRetestsRead, PentestRetestsWrite,
		PentestTemplatesRead, PentestTemplatesWrite,
		PentestReportsWrite, PentestChecklistsManage,
		// Compliance (all)
		ComplianceFrameworksRead,
		ComplianceAssessmentsRead, ComplianceAssessmentsWrite,
		ComplianceMappingsRead, ComplianceMappingsWrite,
		// Reports
		ReportsRead, ReportsWrite, ReportsManage,
		// Threat Intel
		ThreatIntelRead, ThreatIntelWrite,
		// AI Triage
		AITriageRead, AITriageTrigger, AIWorkTake,
		AIKnowledgeRead, AIKnowledgeManage,
		AISettingsRead, AISettingsLimit, AIAccessManage, AIConnectionsManage,
		// Retire import sources
		FindingsSourcesRetire,
		// CTEM (RFC-004 + RFC-005)
		CTEMCyclesRead, CTEMCyclesWrite,
		AttackerProfilesRead, AttackerProfilesWrite,
		BusinessServicesRead, BusinessServicesWrite,
		CompensatingControlsRead, CompensatingControlsWrite,
		PriorityRulesRead, PriorityRulesWrite,
		VerificationChecklistsRead, VerificationChecklistsWrite,
	},

	tenant.RoleMember: {
		// Core (the audit log is owner/admin only)
		DashboardRead,
		SettingsRead,
		ContentRead,
		// Assets (read + write, no delete)
		AssetsRead, AssetsWrite, AssetsImport,
		AssetGroupsRead, AssetGroupsWrite,
		ComponentsRead, ComponentsWrite,
		// Findings (read + write, no delete; fix_apply yes, verify no).
		// Assign + bulk_update are the granular action perms the member
		// effectively already held via findings:write before AUTHZ-05 split the
		// routes onto precise permissions — listed explicitly here so the role
		// matrix reflects real capability (behavior unchanged). Tightening the
		// member's assign/bulk grant is a separate product decision.
		FindingsRead, FindingsWrite,
		FindingsTriage, FindingsStatus, FindingsAssign, FindingsBulkUpdate, FindingsFixApply, FindingsRequest,
		FindingsComment, FindingsSeverity,
		ExposuresRead, ExposuresWrite, ExposuresTriage,
		SuppressionsRead,
		VulnerabilitiesRead,
		RemediationRead, RemediationWrite,
		// Knowledge text in use and open to them; managing it is owner/admin only.
		AIKnowledgeRead,
		AutomationsRead,
		// Scans (read + write, no delete)
		ScansRead, ScansWrite, ScansExecute,
		ScanProfilesRead, ScanProfilesWrite,
		// Template sources and scanner templates: read only. A custom
		// template is code the sensors run, so writing one is owner/admin
		// only (owner decision 2026-10-02, migration 000262).
		ContentSourcesRead,
		ToolsRead,
		TenantToolsRead, TenantToolsWrite,
		ScannerTemplatesRead,
		// Credentials: read only. Template sources, the store's one consumer,
		// are owner/admin only, so writing or rotating one is too.
		SecretStoreRead,
		CIRead, // CI trust and the gate are managed by owners and admins (RFC-051)
		// Sensors: read only. Creating sensors and minting, rotating or
		// revoking their keys is owner/admin only.
		SensorsRead,
		CommandsRead, CommandsWrite,
		ScanZonesRead, // zones are managed by owners and admins (RFC-023 D16)
		// Team (read only)
		TeamRead,
		MembersRead,
		GroupsRead,
		RolesRead,
		// Integrations (read + limited write)
		IntegrationsRead,
		SCMConnectionsRead,
		NotificationsRead,
		APIKeysRead,
		ScanWorkflowsRead, ScanWorkflowsWrite,
		// Settings (read only; billing is owner/admin only)
		SLARead,
		// Attack Surface (read + write; computed attack routes too)
		ScopeRead, ScopeWrite, AttackPathsRead,
		// Validation (legacy)
		PentestRead, PentestWrite,
		// Pentest (read + write, no delete)
		PentestCampaignsRead, PentestCampaignsWrite,
		PentestFindingsRead, PentestFindingsWrite,
		PentestRetestsRead, PentestRetestsWrite,
		PentestTemplatesRead, PentestTemplatesWrite,
		PentestReportsWrite,
		// Compliance (read + write assessments/mappings, no framework write)
		ComplianceFrameworksRead,
		ComplianceAssessmentsRead, ComplianceAssessmentsWrite,
		ComplianceMappingsRead, ComplianceMappingsWrite,
		// Reports (read + write)
		ReportsRead, ReportsWrite,
		// Threat Intel (read only)
		ThreatIntelRead,
		// AI Triage
		AITriageRead, AITriageTrigger, AIWorkTake,
		// CTEM — Members can read/write cycles but cannot manage rules or
		// compensating controls (a control lowers priorities and SLAs)
		CTEMCyclesRead, CTEMCyclesWrite,
		AttackerProfilesRead,
		BusinessServicesRead, BusinessServicesWrite,
		CompensatingControlsRead,
		VerificationChecklistsRead, VerificationChecklistsWrite,
	},

	// Fixes what is assigned to them or their team. Signals only: nothing here
	// closes, verifies, dismisses, re-scores, assigns or deletes a finding, and
	// nothing reads organization settings, members, sensors or integrations.
	tenant.RoleFixer: fixerPermissions,

	// A fixer who also hands out and plans the work inside their data scope.
	tenant.RoleFixLead: append(append([]Permission{}, fixerPermissions...),
		FindingsAssign, RemediationWrite,
	),

	tenant.RoleViewer: {
		// Core (the audit log is owner/admin only)
		DashboardRead,
		SettingsRead,
		ContentRead,
		// Assets (read only)
		AssetsRead,
		AssetGroupsRead,
		ComponentsRead,
		// Findings (read only)
		FindingsRead,
		ExposuresRead,
		SuppressionsRead,
		VulnerabilitiesRead,
		RemediationRead,
		AutomationsRead,
		// Scans (read only)
		ScansRead,
		ScanProfilesRead,
		ContentSourcesRead,
		ToolsRead,
		TenantToolsRead,
		ScannerTemplatesRead,
		CIRead,
		// Sensors (read only)
		SensorsRead,
		CommandsRead,
		ScanZonesRead,
		// Team (read only)
		TeamRead,
		MembersRead,
		GroupsRead,
		RolesRead,
		// Integrations (read only)
		IntegrationsRead,
		SCMConnectionsRead,
		NotificationsRead,
		APIKeysRead,
		ScanWorkflowsRead,
		// Settings (read only; billing is owner/admin only)
		SLARead,
		// Attack Surface (read only; no computed attack routes)
		ScopeRead,
		// Validation (legacy)
		PentestRead,
		// Pentest (read only)
		PentestCampaignsRead, PentestFindingsRead, PentestRetestsRead, PentestTemplatesRead,
		// Compliance (read only)
		ComplianceFrameworksRead, ComplianceAssessmentsRead, ComplianceMappingsRead,
		// Reports (read only)
		ReportsRead,
		// Threat Intel (read only)
		ThreatIntelRead,
		// AI Triage (read only)
		AITriageRead,
		// CTEM (read only)
		CTEMCyclesRead, AttackerProfilesRead, BusinessServicesRead,
		CompensatingControlsRead, VerificationChecklistsRead,
	},
}

// GetPermissionsForRole returns the permissions for a given role.
// Returns empty slice if role is not found.
func GetPermissionsForRole(role tenant.Role) []Permission {
	if perms, ok := RolePermissions[role]; ok {
		return perms
	}
	return []Permission{}
}

// GetPermissionStringsForRole returns the permissions as strings for a given role.
// This is useful for JWT token generation.
func GetPermissionStringsForRole(role tenant.Role) []string {
	return ToStrings(GetPermissionsForRole(role))
}

// HasPermission checks if a role has a specific permission.
func HasPermission(role tenant.Role, perm Permission) bool {
	return Contains(GetPermissionsForRole(role), perm)
}

// HasAnyPermission checks if a role has any of the specified permissions.
func HasAnyPermission(role tenant.Role, perms ...Permission) bool {
	return ContainsAny(GetPermissionsForRole(role), perms...)
}

// HasAllPermissions checks if a role has all of the specified permissions.
func HasAllPermissions(role tenant.Role, perms ...Permission) bool {
	return ContainsAll(GetPermissionsForRole(role), perms...)
}

// CanRead checks if a role has read permission for a resource.
func CanRead(role tenant.Role, resource string) bool {
	perm := Permission(resource + ":read")
	return HasPermission(role, perm)
}

// CanWrite checks if a role has write permission for a resource.
func CanWrite(role tenant.Role, resource string) bool {
	perm := Permission(resource + ":write")
	return HasPermission(role, perm)
}

// CanDelete checks if a role has delete permission for a resource.
func CanDelete(role tenant.Role, resource string) bool {
	perm := Permission(resource + ":delete")
	return HasPermission(role, perm)
}

// fixerPermissions is everything a Remediator may do. TestFixerRole_IsBounded pins
// it: a new entry needs a decision that a developer should have it.
var fixerPermissions = []Permission{
	AssetsRead, ComponentsRead,
	FindingsRead, VulnerabilitiesRead, RemediationRead, SLARead,
	FindingsComment, FindingsFixApply, FindingsRequest,
}
