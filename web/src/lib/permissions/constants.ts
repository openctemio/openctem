/**
 * Permission & Role Constants
 *
 * These constants mirror the backend definitions.
 * Use these for type-safe permission and role checking.
 *
 * Permission naming convention follows hierarchical pattern:
 *   {module}:{subfeature}:{action}
 *
 * Examples:
 *   - integrations:scm:read (read SCM connections)
 *   - assets:groups:write (manage asset groups)
 *   - team:roles:assign (assign roles to users)
 *
 * For simpler permissions without subfeatures:
 *   {module}:{action}
 *
 * Examples:
 *   - dashboard:read
 *   - assets:read
 *
 * Roles: owner, admin, member, viewer
 * - Use roles for high-level access checks (e.g., "is owner")
 * - Use permissions for granular feature access (e.g., "can write assets")
 */

/**
 * Role Constants
 * Match backend tenant.Role values
 */
export const Role = {
  Owner: 'owner',
  Admin: 'admin',
  Member: 'member',
  FixLead: 'remediation_lead',
  Fixer: 'remediator',
  Viewer: 'viewer',
} as const

export type RoleString = (typeof Role)[keyof typeof Role]

/**
 * All roles for validation
 */
export const AllRoles = Object.values(Role)

/**
 * Check if a string is a valid role
 */
export function isValidRole(value: string): value is RoleString {
  return AllRoles.includes(value as RoleString)
}

/**
 * Role hierarchy for comparison
 * Higher index = more privileges
 */
export const RoleHierarchy: Record<RoleString, number> = {
  [Role.Viewer]: 0,
  [Role.Fixer]: 1,
  [Role.FixLead]: 2,
  [Role.Member]: 3,
  [Role.Admin]: 4,
  [Role.Owner]: 5,
}

/**
 * Check if a role has at least the same privileges as another
 * e.g., isRoleAtLeast('admin', 'member') => true
 */
export function isRoleAtLeast(userRole: string, requiredRole: RoleString): boolean {
  const userLevel = RoleHierarchy[userRole as RoleString] ?? -1
  const requiredLevel = RoleHierarchy[requiredRole] ?? -1
  return userLevel >= requiredLevel
}

export const Permission = {
  // ===========================================
  // CORE MODULES
  // ===========================================
  DashboardRead: 'dashboard:read',
  /** Organization dashboards: organization-wide numbers and names, whatever the viewer's own scope. */
  DashboardsOrgView: 'dashboards:org:view',
  /** Create, edit, order and delete organization dashboards; default, audience, schedule. */
  DashboardsOrgManage: 'dashboards:org:manage',
  AuditRead: 'audit:read',
  SettingsRead: 'settings:read',
  SettingsWrite: 'settings:write',

  // ===========================================
  // ASSETS MODULE
  // ===========================================
  AssetsRead: 'assets:read',
  AssetsWrite: 'assets:write',
  AssetsDelete: 'assets:delete',
  AssetsImport: 'assets:import',
  AssetsExport: 'assets:export',

  // Asset Groups (assets:groups:*)
  AssetGroupsRead: 'assets:groups:read',
  AssetGroupsWrite: 'assets:groups:write',
  AssetGroupsDelete: 'assets:groups:delete',

  // Components (assets:components:*)
  // Note: Components (SBOM) is a separate module with its own permissions
  ComponentsRead: 'assets:components:read',
  ComponentsWrite: 'assets:components:write',

  // Note: Repositories and Branches use general assets:* permissions
  // as they are just asset types, not separate security boundaries

  // ===========================================
  // FINDINGS MODULE
  // ===========================================
  FindingsRead: 'findings:read',
  FindingsWrite: 'findings:write',
  FindingsDelete: 'findings:delete',
  FindingsAssign: 'findings:assign',
  FindingsTriage: 'findings:triage',
  FindingsStatus: 'findings:status',
  FindingsExport: 'findings:export',
  FindingsBulkUpdate: 'findings:bulk_update',
  FindingsSourcesRetire: 'findings:sources:retire',
  FindingsApprove: 'findings:approve',
  FindingsFixApply: 'findings:fix_apply',
  FindingsRequest: 'findings:request',
  FindingsVerify: 'findings:verify',
  FindingsComment: 'findings:comment',
  FindingsSeverity: 'findings:severity',

  // Exposures (findings:exposures:*)
  ExposuresRead: 'findings:exposures:read',
  ExposuresWrite: 'findings:exposures:write',
  ExposuresDelete: 'findings:exposures:delete',
  ExposuresTriage: 'findings:exposures:triage',

  // Suppressions (findings:suppressions:*)
  SuppressionsRead: 'findings:suppressions:read',
  SuppressionsWrite: 'findings:suppressions:write',
  SuppressionsDelete: 'findings:suppressions:delete',
  SuppressionsApprove: 'findings:suppressions:approve',

  // Finding lifecycles (sub-statuses and schemes)
  FindingsLifecyclesWrite: 'findings:lifecycles:write',
  FindingsRetestChecksWrite: 'findings:retest_checks:write',
  /** Share a saved list view with the whole organization. */
  FindingsViewsShare: 'findings:views:share',

  // Vulnerabilities (findings:vulnerabilities:*)
  VulnerabilitiesRead: 'findings:vulnerabilities:read',

  // Credentials (findings:credentials:*)
  CredentialsRead: 'findings:credentials:read',
  CredentialsWrite: 'findings:credentials:write',
  // Reveal a leaked credential's plaintext secret (audited). Reads return only
  // a mask and a fingerprint; owners and admins hold this by default.
  CredentialsReveal: 'findings:credentials:reveal',
  // Reveal secret values masked out of finding evidence (auth headers,
  // cookies, tokens). Step-up and audited; owners and admins by default.
  EvidenceReveal: 'findings:evidence:reveal',

  // Remediation (findings:remediation:*)
  RemediationRead: 'findings:remediation:read',
  RemediationWrite: 'findings:remediation:write',

  // Automations (automations:*): read; write drafts, preview, validate,
  // manual runs; publish (go live, approve, roll back, mode, on/off, delete)
  AutomationsRead: 'automations:read',
  AutomationsWrite: 'automations:write',
  AutomationsPublish: 'automations:publish',

  // ===========================================
  // SCANS MODULE
  // ===========================================
  ScansRead: 'scans:read',
  ScansWrite: 'scans:write',
  ScansDelete: 'scans:delete',
  ScansExecute: 'scans:execute',
  ScansApprove: 'scans:approve',

  // Scan Profiles (scans:profiles:*)
  ScanProfilesRead: 'scans:profiles:read',
  ScanProfilesWrite: 'scans:profiles:write',
  ScanProfilesDelete: 'scans:profiles:delete',

  // Sources (scans:sources:*)
  SourcesRead: 'scans:sources:read',
  SourcesWrite: 'scans:sources:write',
  SourcesDelete: 'scans:sources:delete',
  SourcesApprove: 'scans:sources:approve',

  // Tools (scans:tools:*)
  ToolsRead: 'scans:tools:read',
  ToolsWrite: 'scans:tools:write',
  ToolsDelete: 'scans:tools:delete',

  // Tenant Tools (scans:tenant_tools:*)
  TenantToolsRead: 'scans:tenant_tools:read',
  TenantToolsWrite: 'scans:tenant_tools:write',

  // Scanner Templates (scans:templates:*)
  ScannerTemplatesRead: 'scans:templates:read',
  ScannerTemplatesWrite: 'scans:templates:write',
  ScannerTemplatesDelete: 'scans:templates:delete',

  // Content packs (scans:content:*, RFC-061)
  ContentPacksRead: 'scans:content:read',
  ContentPacksWrite: 'scans:content:write',

  // Content catalog (RFC-099)
  ContentRead: 'content:read',
  ContentInstall: 'content:install',
  ContentPublish: 'content:publish',

  // Template Sources (scans:sources:* - shared with Sources)
  TemplateSourcesRead: 'scans:sources:read',
  TemplateSourcesWrite: 'scans:sources:write',
  TemplateSourcesDelete: 'scans:sources:delete',

  // Secret Store (scans:secret_store:*)
  SecretStoreRead: 'scans:secret_store:read',
  SecretStoreWrite: 'scans:secret_store:write',
  SecretStoreDelete: 'scans:secret_store:delete',
  // CI runs, trust configurations and the gate (RFC-051); write and
  // override are admin-only.
  CIRead: 'scans:ci:read',
  // The runs of the holder's repositories only; CIRead covers it.
  CIRunsRead: 'scans:ci:runs:read',
  CIWrite: 'scans:ci:write',
  CIPolicy: 'scans:ci:policy',
  CIOverride: 'scans:ci:override',
  // Scan window policies (RFC-067): change them; lift them for a short
  // time in an emergency (fresh authenticator code, audited).
  ScanWindowsManage: 'scans:windows:manage',
  ScanWindowsOverride: 'scans:windows:override',

  // ===========================================
  // SENSORS MODULE
  // ===========================================
  SensorsRead: 'sensors:read',
  SensorsWrite: 'sensors:write',
  SensorsDelete: 'sensors:delete',

  // Commands (sensors:commands:*)
  CommandsRead: 'sensors:commands:read',
  CommandsWrite: 'sensors:commands:write',

  // Scan zones (sensors:zones:*): RFC-023
  ScanZonesRead: 'sensors:zones:read',
  ScanZonesWrite: 'sensors:zones:write',
  ScanZonesDelete: 'sensors:zones:delete',

  // Sensor proxy pools (sensors:egress:*)
  SensorEgressRead: 'sensors:egress:read',
  SensorEgressWrite: 'sensors:egress:write',
  SensorEgressDelete: 'sensors:egress:delete',

  // Pairing and per-sensor grants (RFC-052)
  SensorsPair: 'sensors:pair',
  SensorsApprove: 'sensors:approve',
  SensorsGrantNarrow: 'sensors:grant:narrow',
  SensorsGrantWiden: 'sensors:grant:widen',
  SensorsRevoke: 'sensors:revoke',

  // ===========================================
  // TEAM MODULE (Access Control)
  // ===========================================
  TeamRead: 'team:read',
  TeamUpdate: 'team:update',
  TeamDelete: 'team:delete',

  // Members (team:members:*)
  MembersRead: 'team:members:read',
  MembersInvite: 'team:members:invite',
  MembersWrite: 'team:members:write',
  ServiceAccountsManage: 'service_accounts:manage',

  // Groups (team:groups:*)
  GroupsRead: 'team:groups:read',
  GroupsWrite: 'team:groups:write',
  GroupsDelete: 'team:groups:delete',
  GroupsMembers: 'team:groups:members',
  GroupsAssets: 'team:groups:assets',

  // Roles (team:roles:*)
  RolesRead: 'team:roles:read',
  RolesWrite: 'team:roles:write',
  RolesDelete: 'team:roles:delete',
  RolesAssign: 'team:roles:assign',

  // Assignment Rules (team:assignment_rules:*)
  AssignmentRulesRead: 'team:assignment_rules:read',
  AssignmentRulesWrite: 'team:assignment_rules:write',
  AssignmentRulesDelete: 'team:assignment_rules:delete',

  // ===========================================
  // INTEGRATIONS MODULE
  // ===========================================
  IntegrationsRead: 'integrations:read',
  IntegrationsManage: 'integrations:manage',

  // SCM Connections (integrations:scm:*)
  ScmConnectionsRead: 'integrations:scm:read',
  ScmConnectionsWrite: 'integrations:scm:write',
  ScmConnectionsDelete: 'integrations:scm:delete',

  // Notifications (integrations:notifications:*)
  NotificationsRead: 'integrations:notifications:read',
  NotificationsWrite: 'integrations:notifications:write',
  NotificationsDelete: 'integrations:notifications:delete',

  // API Keys (integrations:api_keys:*)
  ApiKeysRead: 'integrations:api_keys:read',
  ApiKeysWrite: 'integrations:api_keys:write',
  ApiKeysDelete: 'integrations:api_keys:delete',

  // Scan workflows (scans:workflows:*)
  ScanWorkflowsRead: 'scans:workflows:read',
  ScanWorkflowsWrite: 'scans:workflows:write',
  ScanWorkflowsDelete: 'scans:workflows:delete',

  // ===========================================

  // SLA (settings:sla:*)
  SLARead: 'settings:sla:read',
  SLAWrite: 'settings:sla:write',
  SLADelete: 'settings:sla:delete',

  // ===========================================
  // ATTACK SURFACE MODULE (CTEM Scoping)
  // ===========================================
  ScopeRead: 'attack_surface:scope:read',
  ScopeWrite: 'attack_surface:scope:write',
  ScopeDelete: 'attack_surface:scope:delete',
  // Approve or reject a pending scope exclusion. scope:write only requests
  // one; owners and admins hold this by default.
  ScopeExclusionsApprove: 'attack_surface:scope:exclusions:approve',
  // Create effective scope entries and approve or reject scope requests and
  // widenings (RFC-054). Without it, scope:write only requests a one-off.
  ScopeApprove: 'attack_surface:scope:approve',
  // Bug-bounty programs (RFC-065): view; import, re-import, pause, resume, end and attest.
  ProgramsRead: 'attack_surface:programs:read',
  ProgramsWrite: 'attack_surface:programs:write',
  // Computed attack routes: attack-path scores and detail, exposure chains
  // and threat models. assets:read alone shows inventory, not the routes.
  AttackPathsRead: 'attack_surface:paths:read',

  // ===========================================
  // VALIDATION MODULE (CTEM)
  // ===========================================
  ValidationRead: 'validation:read',
  ValidationWrite: 'validation:write',

  // ===========================================
  // REPORTS MODULE
  // ===========================================
  ReportsRead: 'reports:read',
  ReportsWrite: 'reports:write',
  ReportsManage: 'reports:manage',

  // ===========================================
  // THREAT INTELLIGENCE MODULE
  // ===========================================
  ThreatIntelRead: 'threat_intel:read',
  ThreatIntelWrite: 'threat_intel:write',

  // ===========================================
  // AI TRIAGE MODULE
  // ===========================================
  AITriageRead: 'ai:runs:read',
  AITriageTrigger: 'ai:work:assign',
  AIWorkTake: 'ai:work:assign_own',
  AIKnowledgeRead: 'ai:knowledge:read',
  AIKnowledgeManage: 'ai:knowledge:manage',
  AISettingsRead: 'ai:settings:read',
  AISettingsLimit: 'ai:settings:limit',
  AIAccessManage: 'ai:access:manage',
  AIConnectionsManage: 'ai:connections:manage',

  // ===========================================
  // CTEM MODULE (RFC-004 + RFC-005)
  // ===========================================
  CTEMCyclesRead: 'ctem:cycles:read',
  CTEMCyclesWrite: 'ctem:cycles:write',
  AttackerProfilesRead: 'ctem:attacker_profiles:read',
  AttackerProfilesWrite: 'ctem:attacker_profiles:write',
  BusinessServicesRead: 'ctem:business_services:read',
  BusinessServicesWrite: 'ctem:business_services:write',
  CompensatingControlsRead: 'ctem:compensating_controls:read',
  CompensatingControlsWrite: 'ctem:compensating_controls:write',
  PriorityRulesRead: 'ctem:priority_rules:read',
  PriorityRulesWrite: 'ctem:priority_rules:write',
  VerificationChecklistsRead: 'ctem:verification_checklists:read',
  VerificationChecklistsWrite: 'ctem:verification_checklists:write',

  // ===========================================
  // LEGACY ALIASES (for backward compatibility)
  // ===========================================
  MembersManage: 'team:members:write', // Alias for MembersWrite
  PentestRead: 'validation:read', // Alias for ValidationRead (legacy)
  PentestWrite: 'validation:write', // Alias for ValidationWrite (legacy)
  GroupsPermissions: 'team:groups:write', // Alias for GroupsWrite

  // Pentest granular permissions
  PentestCampaignsRead: 'pentest:campaigns:read',
  PentestCampaignsWrite: 'pentest:campaigns:write',
  PentestCampaignsDelete: 'pentest:campaigns:delete',
  PentestFindingsRead: 'pentest:findings:read',
  PentestFindingsWrite: 'pentest:findings:write',
  PentestFindingsDelete: 'pentest:findings:delete',
  PentestRetestsRead: 'pentest:retests:read',
  PentestRetestsWrite: 'pentest:retests:write',
  PentestTemplatesRead: 'pentest:templates:read',
  PentestTemplatesWrite: 'pentest:templates:write',
  PentestReportsWrite: 'pentest:reports:write',
  PentestChecklistsManage: 'pentest:checklists:manage',

  // Compliance permissions
  ComplianceFrameworksRead: 'compliance:frameworks:read',
  ComplianceAssessmentsRead: 'compliance:assessments:read',
  ComplianceAssessmentsWrite: 'compliance:assessments:write',
  ComplianceMappingsRead: 'compliance:mappings:read',
  ComplianceMappingsWrite: 'compliance:mappings:write',

  // Legacy project permissions (mapped to assets)
  ProjectsRead: 'assets:read',
  ProjectsWrite: 'assets:write',
  ProjectsDelete: 'assets:delete',
} as const

/**
 * Permission string type
 */
export type PermissionString = (typeof Permission)[keyof typeof Permission]

/**
 * Permissions only the system owner and admin roles carry (settings decision
 * B1): the API refuses them on a custom role. Mirrors
 * server/pkg/domain/permission/admin_only.go.
 */
export const ADMIN_ONLY_PERMISSIONS: readonly string[] = [
  Permission.SensorsWrite,
  Permission.SensorsDelete,
  Permission.ScanZonesWrite,
  Permission.ScanZonesDelete,
  Permission.SensorsPair,
  Permission.SensorsApprove,
  Permission.SensorsGrantNarrow,
  Permission.SensorsGrantWiden,
  Permission.SensorsRevoke,
  Permission.CIWrite,
]

/**
 * Permissions that recruit people, hand out roles, read stored secrets or
 * reconfigure the organization. No bulk button of the role editor ticks them.
 * Mirrors server/pkg/domain/permission/privileged.go.
 */
export const PRIVILEGED_PERMISSIONS: readonly string[] = [
  Permission.MembersInvite,
  Permission.MembersWrite,
  Permission.ServiceAccountsManage,
  Permission.GroupsWrite,
  Permission.GroupsMembers,
  Permission.GroupsAssets,
  Permission.RolesWrite,
  Permission.RolesDelete,
  Permission.RolesAssign,
  Permission.ApiKeysWrite,
  Permission.SecretStoreRead,
  Permission.SecretStoreWrite,
  Permission.IntegrationsManage,
  Permission.ScmConnectionsWrite,
  Permission.SettingsWrite,
  Permission.AIAccessManage,
]

/**
 * All permission values as an array
 */
export const AllPermissions = Object.values(Permission)

/**
 * Check if a string is a valid permission
 */
export function isValidPermission(value: string): value is PermissionString {
  return AllPermissions.includes(value as PermissionString)
}

/**
 * Permission groups for common use cases
 */
export const PermissionGroups = {
  // All read permissions
  AllRead: [
    Permission.DashboardRead,
    Permission.AuditRead,
    Permission.SettingsRead,
    Permission.AssetsRead,
    Permission.AssetGroupsRead,
    Permission.ComponentsRead,
    Permission.FindingsRead,
    Permission.ExposuresRead,
    Permission.SuppressionsRead,
    Permission.VulnerabilitiesRead,
    Permission.CredentialsRead,
    Permission.RemediationRead,
    Permission.AutomationsRead,
    Permission.ScansRead,
    Permission.ScanProfilesRead,
    Permission.SourcesRead,
    Permission.ToolsRead,
    Permission.TenantToolsRead,
    Permission.ScannerTemplatesRead,
    Permission.ContentPacksRead,
    Permission.ContentRead,
    Permission.TemplateSourcesRead,
    Permission.SecretStoreRead,
    Permission.CIRead,
    Permission.SensorsRead,
    Permission.CommandsRead,
    Permission.ScanZonesRead,
    Permission.TeamRead,
    Permission.MembersRead,
    Permission.GroupsRead,
    Permission.RolesRead,
    Permission.AssignmentRulesRead,
    Permission.IntegrationsRead,
    Permission.ScmConnectionsRead,
    Permission.NotificationsRead,
    Permission.ApiKeysRead,
    Permission.ScanWorkflowsRead,
    Permission.SLARead,
    Permission.ScopeRead,
    Permission.ValidationRead,
    Permission.PentestCampaignsRead,
    Permission.PentestFindingsRead,
    Permission.PentestRetestsRead,
    Permission.PentestTemplatesRead,
    Permission.ComplianceFrameworksRead,
    Permission.ComplianceAssessmentsRead,
    Permission.ComplianceMappingsRead,
    Permission.ReportsRead,
    Permission.ThreatIntelRead,
    Permission.AITriageRead,
  ],

  // All write permissions
  AllWrite: [
    Permission.SettingsWrite,
    Permission.AssetsWrite,
    Permission.AssetGroupsWrite,
    Permission.ComponentsWrite,
    Permission.FindingsWrite,
    Permission.ExposuresWrite,
    Permission.SuppressionsWrite,
    Permission.CredentialsWrite,
    Permission.RemediationWrite,
    Permission.AutomationsWrite,
    Permission.AutomationsPublish,
    Permission.ScansWrite,
    Permission.ScanProfilesWrite,
    Permission.SourcesWrite,
    Permission.ToolsWrite,
    Permission.TenantToolsWrite,
    Permission.ScannerTemplatesWrite,
    Permission.ContentPacksWrite,
    Permission.ContentInstall,
    Permission.ContentPublish,
    Permission.TemplateSourcesWrite,
    Permission.SecretStoreWrite,
    Permission.CIWrite,
    Permission.CIPolicy,
    Permission.CIOverride,
    Permission.ScanWindowsManage,
    Permission.ScanWindowsOverride,
    Permission.SensorsWrite,
    Permission.CommandsWrite,
    Permission.ScanZonesWrite,
    Permission.TeamUpdate,
    Permission.MembersWrite,
    Permission.GroupsWrite,
    Permission.RolesWrite,
    Permission.AssignmentRulesWrite,
    Permission.ScmConnectionsWrite,
    Permission.NotificationsWrite,
    Permission.ApiKeysWrite,
    Permission.ScanWorkflowsWrite,
    Permission.SLAWrite,
    Permission.ScopeWrite,
    Permission.ValidationWrite,
    Permission.PentestCampaignsWrite,
    Permission.PentestFindingsWrite,
    Permission.PentestRetestsWrite,
    Permission.PentestTemplatesWrite,
    Permission.PentestReportsWrite,
    Permission.PentestChecklistsManage,
    Permission.ComplianceAssessmentsWrite,
    Permission.ComplianceMappingsWrite,
    Permission.ReportsWrite,
    Permission.ThreatIntelWrite,
  ],

  // All delete permissions
  AllDelete: [
    Permission.AssetsDelete,
    Permission.AssetGroupsDelete,
    Permission.FindingsDelete,
    Permission.ExposuresDelete,
    Permission.SuppressionsDelete,
    Permission.FindingsLifecyclesWrite,
    Permission.FindingsRetestChecksWrite,
    Permission.ScansDelete,
    Permission.ScanProfilesDelete,
    Permission.SourcesDelete,
    Permission.ToolsDelete,
    Permission.ScannerTemplatesDelete,
    Permission.TemplateSourcesDelete,
    Permission.SecretStoreDelete,
    Permission.SensorsDelete,
    Permission.ScanZonesDelete,
    Permission.TeamDelete,
    Permission.GroupsDelete,
    Permission.RolesDelete,
    Permission.AssignmentRulesDelete,
    Permission.ScmConnectionsDelete,
    Permission.NotificationsDelete,
    Permission.ApiKeysDelete,
    Permission.ScanWorkflowsDelete,
    Permission.SLADelete,
    Permission.ScopeDelete,
    Permission.PentestCampaignsDelete,
    Permission.PentestFindingsDelete,
  ],

  // Team management permissions
  TeamManagement: [
    Permission.TeamRead,
    Permission.TeamUpdate,
    Permission.MembersRead,
    Permission.MembersInvite,
    Permission.MembersWrite,
    Permission.ServiceAccountsManage,
    Permission.GroupsRead,
    Permission.GroupsWrite,
    Permission.GroupsMembers,
    Permission.GroupsAssets,
    Permission.RolesRead,
    Permission.RolesWrite,
    Permission.RolesAssign,
  ],

  // Security/vulnerability permissions
  Security: [
    Permission.FindingsRead,
    Permission.FindingsWrite,
    Permission.FindingsDelete,
    Permission.ExposuresRead,
    Permission.ExposuresWrite,
    Permission.VulnerabilitiesRead,
    Permission.CredentialsRead,
    Permission.CredentialsWrite,
    Permission.ValidationRead,
    Permission.ValidationWrite,
    Permission.ScopeRead,
    Permission.ScopeWrite,
    Permission.ThreatIntelRead,
  ],
} as const

/**
 * Human-readable permission labels for UI display
 * Used in tooltips when user lacks permission
 */
export const PermissionLabels: Partial<Record<PermissionString, string>> = {
  // Core
  [Permission.DashboardRead]: 'View Dashboard',
  [Permission.DashboardsOrgView]: 'View Organization Dashboards',
  [Permission.DashboardsOrgManage]: 'Manage Organization Dashboards',
  [Permission.AuditRead]: 'View Audit Logs',
  [Permission.SettingsRead]: 'View Settings',
  [Permission.SettingsWrite]: 'Manage Settings',

  // Assets
  [Permission.AssetsRead]: 'View Assets',
  [Permission.AssetsWrite]: 'Edit Assets',
  [Permission.AssetsDelete]: 'Delete Assets',
  [Permission.AssetsImport]: 'Import Assets',
  [Permission.AssetsExport]: 'Export Assets',
  [Permission.AssetGroupsRead]: 'View Asset Groups',
  [Permission.AssetGroupsWrite]: 'Manage Asset Groups',
  [Permission.AssetGroupsDelete]: 'Delete Asset Groups',
  [Permission.ComponentsRead]: 'View Components',
  [Permission.ComponentsWrite]: 'Edit Components',

  // Findings
  [Permission.FindingsRead]: 'View Findings',
  [Permission.FindingsWrite]: 'Edit Findings',
  [Permission.FindingsDelete]: 'Delete Findings',
  [Permission.FindingsAssign]: 'Assign Findings',
  [Permission.FindingsTriage]: 'Triage Findings',
  [Permission.FindingsExport]: 'Export Findings',
  [Permission.FindingsStatus]: 'Change Finding Status',
  [Permission.FindingsBulkUpdate]: 'Bulk Update Findings',
  [Permission.FindingsSourcesRetire]: 'Retire Import Sources',
  [Permission.FindingsApprove]: 'Approve Findings',
  [Permission.ExposuresRead]: 'View Exposures',
  [Permission.ExposuresWrite]: 'Manage Exposures',
  [Permission.ExposuresDelete]: 'Delete Exposures',
  [Permission.ExposuresTriage]: 'Triage Exposures',
  [Permission.SuppressionsRead]: 'View Suppressions',
  [Permission.SuppressionsWrite]: 'Manage Suppressions',
  [Permission.SuppressionsDelete]: 'Delete Suppressions',
  [Permission.SuppressionsApprove]: 'Approve Suppressions',
  [Permission.FindingsLifecyclesWrite]: 'Manage Finding Lifecycles',
  [Permission.FindingsRetestChecksWrite]: 'Manage Finding Retest Checks',
  [Permission.FindingsViewsShare]: 'Share Saved Views With the Organization',
  [Permission.VulnerabilitiesRead]: 'View Vulnerabilities',
  [Permission.CredentialsRead]: 'See Leaked Accounts',
  [Permission.CredentialsWrite]: 'Handle Leaked Accounts',
  [Permission.RemediationRead]: 'View Remediation',
  [Permission.RemediationWrite]: 'Manage Remediation',
  [Permission.AutomationsRead]: 'View Automations',
  [Permission.AutomationsWrite]: 'Edit Automations',
  [Permission.AutomationsPublish]: 'Publish Automations',

  // Scans
  [Permission.ScansRead]: 'View Scans',
  [Permission.ScansWrite]: 'Manage Scans',
  [Permission.ScansDelete]: 'Delete Scans',
  [Permission.ScansExecute]: 'Execute Scans',
  [Permission.ScansApprove]: 'Approve Scans',
  [Permission.ScanProfilesRead]: 'View Scan Profiles',
  [Permission.ScanProfilesWrite]: 'Manage Scan Profiles',
  [Permission.ScanProfilesDelete]: 'Delete Scan Profiles',
  [Permission.SourcesRead]: 'View Sources',
  [Permission.SourcesWrite]: 'Manage Sources',
  [Permission.SourcesDelete]: 'Delete Sources',
  [Permission.ToolsRead]: 'View Tools',
  [Permission.ToolsWrite]: 'Manage Tools',
  [Permission.ToolsDelete]: 'Delete Tools',
  [Permission.TenantToolsRead]: 'View Tool Configs',
  [Permission.TenantToolsWrite]: 'Manage Tool Configs',
  [Permission.ScannerTemplatesRead]: 'View Scanner Templates',
  [Permission.ScannerTemplatesWrite]: 'Manage Scanner Templates',
  [Permission.ScannerTemplatesDelete]: 'Delete Scanner Templates',
  [Permission.ContentPacksRead]: 'View Content Packs',
  [Permission.ContentPacksWrite]: 'Manage Content Packs',
  [Permission.ContentRead]: 'View Content Catalog',
  [Permission.ContentInstall]: 'Install Content',
  [Permission.ContentPublish]: 'Publish Private Content',
  // Note: TemplateSourcesRead/Write/Delete use the same permission strings as SourcesRead/Write/Delete
  // so they share the same labels
  [Permission.SecretStoreRead]: 'View Secret Store',
  [Permission.SecretStoreWrite]: 'Manage Secret Store',
  [Permission.SecretStoreDelete]: 'Delete Secrets',
  [Permission.CIRead]: 'View CI/CD',
  [Permission.CIRunsRead]: 'View CI Runs Only',
  [Permission.CIWrite]: 'Manage CI Trust',
  [Permission.CIPolicy]: 'Manage CI Gate Policies',
  [Permission.CIOverride]: 'Override the CI Gate',
  [Permission.ScanWindowsManage]: 'Manage Scan Windows',
  [Permission.ScanWindowsOverride]: 'Override Scan Windows',

  // Sensors
  [Permission.SensorsRead]: 'View Sensors',
  [Permission.SensorsWrite]: 'Manage Sensors',
  [Permission.SensorsDelete]: 'Delete Sensors',
  [Permission.CommandsRead]: 'View Commands',
  [Permission.CommandsWrite]: 'Send Commands',
  [Permission.ScanZonesRead]: 'View Scan Zones',
  [Permission.ScanZonesWrite]: 'Manage Scan Zones',
  [Permission.ScanZonesDelete]: 'Delete Scan Zones',
  [Permission.SensorsPair]: 'Pair Sensors',
  [Permission.SensorsApprove]: 'Approve Sensors',
  [Permission.SensorsGrantNarrow]: 'Narrow Sensor Grants',
  [Permission.SensorsGrantWiden]: 'Widen Sensor Grants',
  [Permission.SensorsRevoke]: 'Revoke Sensors',

  // Team
  [Permission.TeamRead]: 'View Team Settings',
  [Permission.TeamUpdate]: 'Update Team Settings',
  [Permission.TeamDelete]: 'Delete Team',
  [Permission.MembersRead]: 'View Members',
  [Permission.MembersInvite]: 'Invite Members',
  [Permission.MembersWrite]: 'Manage Members',
  [Permission.ServiceAccountsManage]: 'Manage Service Accounts',
  [Permission.GroupsRead]: 'View Groups',
  [Permission.GroupsWrite]: 'Manage Groups',
  [Permission.GroupsDelete]: 'Delete Groups',
  [Permission.GroupsMembers]: 'Manage Group Members',
  [Permission.GroupsAssets]: 'Manage Group Assets',
  [Permission.RolesRead]: 'View Roles',
  [Permission.RolesWrite]: 'Manage Roles',
  [Permission.RolesDelete]: 'Delete Roles',
  [Permission.RolesAssign]: 'Assign Roles',
  [Permission.AssignmentRulesRead]: 'View Assignment Rules',
  [Permission.AssignmentRulesWrite]: 'Manage Assignment Rules',
  [Permission.AssignmentRulesDelete]: 'Delete Assignment Rules',

  // Integrations
  [Permission.IntegrationsRead]: 'View Integrations',
  [Permission.IntegrationsManage]: 'Manage Integrations',
  [Permission.ScmConnectionsRead]: 'View SCM Connections',
  [Permission.ScmConnectionsWrite]: 'Manage SCM Connections',
  [Permission.ScmConnectionsDelete]: 'Delete SCM Connections',
  [Permission.NotificationsRead]: 'View Notifications',
  [Permission.NotificationsWrite]: 'Manage Notifications',
  [Permission.NotificationsDelete]: 'Delete Notifications',
  [Permission.ApiKeysRead]: 'View API Keys',
  [Permission.ApiKeysWrite]: 'Manage API Keys',
  [Permission.ApiKeysDelete]: 'Delete API Keys',
  [Permission.ScanWorkflowsRead]: 'View Scan Workflows',
  [Permission.ScanWorkflowsWrite]: 'Manage Scan Workflows',
  [Permission.ScanWorkflowsDelete]: 'Delete Scan Workflows',

  // Settings
  [Permission.SLARead]: 'View SLA',
  [Permission.SLAWrite]: 'Manage SLA',
  [Permission.SLADelete]: 'Delete SLA',

  // Attack Surface
  [Permission.ScopeRead]: 'View Scope',
  [Permission.ScopeWrite]: 'Manage Scope',
  [Permission.ScopeDelete]: 'Delete Scope',
  [Permission.ScopeExclusionsApprove]: 'Approve Scope Exclusions',
  [Permission.ScopeApprove]: 'Approve Scope Changes',

  // Validation (legacy)
  [Permission.ValidationRead]: 'View Validation',
  [Permission.ValidationWrite]: 'Manage Validation',

  // Pentest (granular)
  [Permission.PentestCampaignsRead]: 'View Pentest Campaigns',
  [Permission.PentestCampaignsWrite]: 'Manage Pentest Campaigns',
  [Permission.PentestCampaignsDelete]: 'Delete Pentest Campaigns',
  [Permission.PentestFindingsRead]: 'View Pentest Findings',
  [Permission.PentestFindingsWrite]: 'Manage Pentest Findings',
  [Permission.PentestFindingsDelete]: 'Delete Pentest Findings',
  [Permission.PentestRetestsRead]: 'View Pentest Retests',
  [Permission.PentestRetestsWrite]: 'Manage Pentest Retests',
  [Permission.PentestTemplatesRead]: 'View Pentest Templates',
  [Permission.PentestTemplatesWrite]: 'Manage Pentest Templates',
  [Permission.PentestReportsWrite]: 'Manage Pentest Reports',
  [Permission.PentestChecklistsManage]: 'Manage Pentest Checklists',

  // Compliance
  [Permission.ComplianceFrameworksRead]: 'View Compliance Frameworks',
  [Permission.ComplianceAssessmentsRead]: 'View Compliance Assessments',
  [Permission.ComplianceAssessmentsWrite]: 'Manage Compliance Assessments',
  [Permission.ComplianceMappingsRead]: 'View Compliance Mappings',
  [Permission.ComplianceMappingsWrite]: 'Manage Compliance Mappings',

  // Reports
  [Permission.ReportsRead]: 'View Reports',
  [Permission.ReportsWrite]: 'Create Reports',
  [Permission.ReportsManage]: 'Manage Report Schedules',

  // Threat Intel
  [Permission.ThreatIntelRead]: 'View Threat Intel',
  [Permission.ThreatIntelWrite]: 'Manage Threat Intel',

  // AI Triage
  [Permission.AITriageRead]: 'See what AI read and what it cost',
  [Permission.AITriageTrigger]: 'Give findings to AI',
  [Permission.AIWorkTake]: 'Give Work to Own AI Agents',
  [Permission.AIKnowledgeRead]: 'View AI Knowledge',
  [Permission.AIKnowledgeManage]: 'Manage AI Knowledge',
  [Permission.AISettingsRead]: 'View AI Settings',
  [Permission.AISettingsLimit]: 'Pause AI and Lower Its Limits',
  [Permission.AIAccessManage]: 'Choose Who Can Use AI',
  [Permission.AIConnectionsManage]: 'Manage AI Connections',

  // Note: Legacy aliases (MembersManage, etc.) map to
  // the same permission IDs as their canonical counterparts, so their
  // labels are inherited automatically.
  [Permission.FindingsComment]: 'Comment on Findings',
  [Permission.FindingsSeverity]: 'Change Finding Severity',
  [Permission.FindingsRequest]: 'Request Finding Decisions',
}

/**
 * Get human-readable label for a permission
 * Falls back to formatted permission string if no label defined
 */
export function getPermissionLabel(permission: string): string {
  const label = PermissionLabels[permission as PermissionString]
  if (label) return label

  // Fallback: format permission string (e.g., "assets:write" -> "Assets Write")
  return permission
    .split(':')
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(' ')
}

/**
 * Role to Permissions mapping
 * Maps each role to its default permissions.
 * This mirrors the backend role_mapping.go to enable client-side permission derivation.
 */
export const RolePermissions: Record<RoleString, PermissionString[]> = {
  [Role.Owner]: [
    // Core
    Permission.DashboardRead,
    Permission.DashboardsOrgView,
    Permission.DashboardsOrgManage,
    Permission.AuditRead,
    Permission.SettingsRead,
    Permission.SettingsWrite,
    // Assets
    Permission.AssetsRead,
    Permission.AssetsWrite,
    Permission.AssetsDelete,
    Permission.AssetsImport,
    Permission.AssetsExport,
    Permission.AssetGroupsRead,
    Permission.AssetGroupsWrite,
    Permission.AssetGroupsDelete,
    Permission.ComponentsRead,
    Permission.ComponentsWrite,
    // Findings
    Permission.FindingsRead,
    Permission.FindingsWrite,
    Permission.FindingsDelete,
    Permission.FindingsAssign,
    Permission.FindingsTriage,
    Permission.FindingsStatus,
    Permission.FindingsExport,
    Permission.FindingsBulkUpdate,
    Permission.FindingsApprove,
    Permission.FindingsFixApply,
    Permission.FindingsVerify,
    Permission.FindingsComment,
    Permission.FindingsSeverity,
    Permission.FindingsRequest,
    Permission.FindingsSourcesRetire,
    Permission.ExposuresRead,
    Permission.ExposuresWrite,
    Permission.ExposuresDelete,
    Permission.ExposuresTriage,
    Permission.SuppressionsRead,
    Permission.SuppressionsWrite,
    Permission.SuppressionsDelete,
    Permission.FindingsLifecyclesWrite,
    Permission.FindingsRetestChecksWrite,
    Permission.FindingsViewsShare,
    Permission.SuppressionsApprove,
    Permission.VulnerabilitiesRead,
    Permission.CredentialsRead,
    Permission.CredentialsWrite,
    Permission.RemediationRead,
    Permission.RemediationWrite,
    Permission.AutomationsRead,
    Permission.AutomationsWrite,
    Permission.AutomationsPublish,
    // Scans
    Permission.ScansRead,
    Permission.ScansWrite,
    Permission.ScansDelete,
    Permission.ScansExecute,
    Permission.ScansApprove,
    Permission.ScanProfilesRead,
    Permission.ScanProfilesWrite,
    Permission.ScanProfilesDelete,
    Permission.SourcesRead,
    Permission.SourcesWrite,
    Permission.SourcesDelete,
    Permission.ToolsRead,
    Permission.ToolsWrite,
    Permission.ToolsDelete,
    Permission.TenantToolsRead,
    Permission.TenantToolsWrite,
    Permission.ScannerTemplatesRead,
    Permission.ScannerTemplatesWrite,
    Permission.ScannerTemplatesDelete,
    Permission.ContentPacksRead,
    Permission.ContentPacksWrite,
    Permission.ContentRead,
    Permission.ContentInstall,
    Permission.ContentPublish,
    Permission.SecretStoreRead,
    Permission.SecretStoreWrite,
    Permission.SecretStoreDelete,
    Permission.CIRead,
    Permission.CIWrite,
    Permission.CIPolicy,
    Permission.CIOverride,
    Permission.ScanWindowsManage,
    Permission.ScanWindowsOverride,
    // Sensors
    Permission.SensorsRead,
    Permission.SensorsWrite,
    Permission.SensorsDelete,
    Permission.CommandsRead,
    Permission.CommandsWrite,
    Permission.ScanZonesRead,
    Permission.ScanZonesWrite,
    Permission.ScanZonesDelete,
    Permission.SensorsPair,
    Permission.SensorsApprove,
    Permission.SensorsGrantNarrow,
    Permission.SensorsGrantWiden,
    Permission.SensorsRevoke,
    // Team
    Permission.TeamRead,
    Permission.TeamUpdate,
    Permission.TeamDelete,
    Permission.MembersRead,
    Permission.MembersInvite,
    Permission.MembersWrite,
    Permission.ServiceAccountsManage,
    Permission.GroupsRead,
    Permission.GroupsWrite,
    Permission.GroupsDelete,
    Permission.GroupsMembers,
    Permission.GroupsAssets,
    Permission.RolesRead,
    Permission.RolesWrite,
    Permission.RolesDelete,
    Permission.RolesAssign,
    Permission.AssignmentRulesRead,
    Permission.AssignmentRulesWrite,
    Permission.AssignmentRulesDelete,
    // Integrations
    Permission.IntegrationsRead,
    Permission.IntegrationsManage,
    Permission.ScmConnectionsRead,
    Permission.ScmConnectionsWrite,
    Permission.ScmConnectionsDelete,
    Permission.NotificationsRead,
    Permission.NotificationsWrite,
    Permission.NotificationsDelete,
    Permission.ApiKeysRead,
    Permission.ApiKeysWrite,
    Permission.ApiKeysDelete,
    Permission.ScanWorkflowsRead,
    Permission.ScanWorkflowsWrite,
    Permission.ScanWorkflowsDelete,
    // Settings
    Permission.SLARead,
    Permission.SLAWrite,
    Permission.SLADelete,
    // Attack Surface
    Permission.ScopeRead,
    Permission.ScopeWrite,
    Permission.ScopeDelete,
    Permission.ScopeExclusionsApprove,
    Permission.ScopeApprove,
    // Validation (legacy)
    Permission.ValidationRead,
    Permission.ValidationWrite,
    // Pentest (granular - all)
    Permission.PentestCampaignsRead,
    Permission.PentestCampaignsWrite,
    Permission.PentestCampaignsDelete,
    Permission.PentestFindingsRead,
    Permission.PentestFindingsWrite,
    Permission.PentestFindingsDelete,
    Permission.PentestRetestsRead,
    Permission.PentestRetestsWrite,
    Permission.PentestTemplatesRead,
    Permission.PentestTemplatesWrite,
    Permission.PentestReportsWrite,
    Permission.PentestChecklistsManage,
    // Compliance (all)
    Permission.ComplianceFrameworksRead,
    Permission.ComplianceAssessmentsRead,
    Permission.ComplianceAssessmentsWrite,
    Permission.ComplianceMappingsRead,
    Permission.ComplianceMappingsWrite,
    // Reports
    Permission.ReportsRead,
    Permission.ReportsWrite,
    Permission.ReportsManage,
    // Threat Intel
    Permission.ThreatIntelRead,
    Permission.ThreatIntelWrite,
    // AI Triage
    Permission.AITriageRead,
    Permission.AITriageTrigger,
    Permission.AIWorkTake,
    Permission.AIKnowledgeRead,
    Permission.AIKnowledgeManage,
    Permission.AISettingsRead,
    Permission.AISettingsLimit,
    Permission.AIAccessManage,
    Permission.AIConnectionsManage,
  ],

  [Role.Admin]: [
    // Core
    Permission.DashboardRead,
    Permission.DashboardsOrgView,
    Permission.DashboardsOrgManage,
    Permission.AuditRead,
    Permission.SettingsRead,
    Permission.SettingsWrite,
    // Assets
    Permission.AssetsRead,
    Permission.AssetsWrite,
    Permission.AssetsDelete,
    Permission.AssetsImport,
    Permission.AssetsExport,
    Permission.AssetGroupsRead,
    Permission.AssetGroupsWrite,
    Permission.AssetGroupsDelete,
    Permission.ComponentsRead,
    Permission.ComponentsWrite,
    // Findings
    Permission.FindingsRead,
    Permission.FindingsWrite,
    Permission.FindingsDelete,
    Permission.FindingsAssign,
    Permission.FindingsTriage,
    Permission.FindingsStatus,
    Permission.FindingsExport,
    Permission.FindingsBulkUpdate,
    Permission.FindingsApprove,
    Permission.FindingsFixApply,
    Permission.FindingsVerify,
    Permission.FindingsComment,
    Permission.FindingsSeverity,
    Permission.FindingsRequest,
    Permission.FindingsSourcesRetire,
    Permission.ExposuresRead,
    Permission.ExposuresWrite,
    Permission.ExposuresDelete,
    Permission.ExposuresTriage,
    Permission.SuppressionsRead,
    Permission.SuppressionsWrite,
    Permission.SuppressionsDelete,
    Permission.FindingsLifecyclesWrite,
    Permission.FindingsRetestChecksWrite,
    Permission.FindingsViewsShare,
    Permission.VulnerabilitiesRead,
    Permission.CredentialsRead,
    Permission.CredentialsWrite,
    Permission.RemediationRead,
    Permission.RemediationWrite,
    Permission.AutomationsRead,
    Permission.AutomationsWrite,
    Permission.AutomationsPublish,
    // Scans
    Permission.ScansRead,
    Permission.ScansWrite,
    Permission.ScansDelete,
    Permission.ScansExecute,
    Permission.ScansApprove,
    Permission.ScanProfilesRead,
    Permission.ScanProfilesWrite,
    Permission.ScanProfilesDelete,
    Permission.SourcesRead,
    Permission.SourcesWrite,
    Permission.SourcesDelete,
    Permission.ToolsRead,
    Permission.ToolsWrite,
    Permission.ToolsDelete,
    Permission.TenantToolsRead,
    Permission.TenantToolsWrite,
    Permission.ScannerTemplatesRead,
    Permission.ScannerTemplatesWrite,
    Permission.ScannerTemplatesDelete,
    Permission.ContentPacksRead,
    Permission.ContentPacksWrite,
    Permission.ContentRead,
    Permission.ContentInstall,
    Permission.ContentPublish,
    Permission.SecretStoreRead,
    Permission.SecretStoreWrite,
    Permission.SecretStoreDelete,
    Permission.CIRead,
    Permission.CIWrite,
    Permission.CIPolicy,
    Permission.CIOverride,
    Permission.ScanWindowsManage,
    Permission.ScanWindowsOverride,
    // Sensors
    Permission.SensorsRead,
    Permission.SensorsWrite,
    Permission.SensorsDelete,
    Permission.CommandsRead,
    Permission.CommandsWrite,
    Permission.ScanZonesRead,
    Permission.ScanZonesWrite,
    Permission.ScanZonesDelete,
    Permission.SensorsPair,
    Permission.SensorsApprove,
    Permission.SensorsGrantNarrow,
    Permission.SensorsGrantWiden,
    Permission.SensorsRevoke,
    // Team (no team:delete)
    Permission.TeamRead,
    Permission.TeamUpdate,
    Permission.MembersRead,
    Permission.MembersInvite,
    Permission.MembersWrite,
    Permission.ServiceAccountsManage,
    Permission.GroupsRead,
    Permission.GroupsWrite,
    Permission.GroupsDelete,
    Permission.GroupsMembers,
    Permission.GroupsAssets,
    Permission.RolesRead,
    Permission.RolesWrite,
    Permission.RolesDelete,
    Permission.RolesAssign,
    Permission.AssignmentRulesRead,
    Permission.AssignmentRulesWrite,
    Permission.AssignmentRulesDelete,
    // Integrations
    Permission.IntegrationsRead,
    Permission.IntegrationsManage,
    Permission.ScmConnectionsRead,
    Permission.ScmConnectionsWrite,
    Permission.ScmConnectionsDelete,
    Permission.NotificationsRead,
    Permission.NotificationsWrite,
    Permission.NotificationsDelete,
    Permission.ApiKeysRead,
    Permission.ApiKeysWrite,
    Permission.ApiKeysDelete,
    Permission.ScanWorkflowsRead,
    Permission.ScanWorkflowsWrite,
    Permission.ScanWorkflowsDelete,
    // Settings (billing read only)
    Permission.SLARead,
    Permission.SLAWrite,
    Permission.SLADelete,
    // Attack Surface
    Permission.ScopeRead,
    Permission.ScopeWrite,
    Permission.ScopeDelete,
    Permission.ScopeExclusionsApprove,
    Permission.ScopeApprove,
    // Validation (legacy)
    Permission.ValidationRead,
    Permission.ValidationWrite,
    // Pentest (granular - all)
    Permission.PentestCampaignsRead,
    Permission.PentestCampaignsWrite,
    Permission.PentestCampaignsDelete,
    Permission.PentestFindingsRead,
    Permission.PentestFindingsWrite,
    Permission.PentestFindingsDelete,
    Permission.PentestRetestsRead,
    Permission.PentestRetestsWrite,
    Permission.PentestTemplatesRead,
    Permission.PentestTemplatesWrite,
    Permission.PentestReportsWrite,
    Permission.PentestChecklistsManage,
    // Compliance (all)
    Permission.ComplianceFrameworksRead,
    Permission.ComplianceAssessmentsRead,
    Permission.ComplianceAssessmentsWrite,
    Permission.ComplianceMappingsRead,
    Permission.ComplianceMappingsWrite,
    // Reports
    Permission.ReportsRead,
    Permission.ReportsWrite,
    Permission.ReportsManage,
    // Threat Intel
    Permission.ThreatIntelRead,
    Permission.ThreatIntelWrite,
    // AI Triage
    Permission.AITriageRead,
    Permission.AITriageTrigger,
    Permission.AIWorkTake,
    Permission.AIKnowledgeRead,
    Permission.AIKnowledgeManage,
    Permission.AISettingsRead,
    Permission.AISettingsLimit,
    Permission.AIAccessManage,
    Permission.AIConnectionsManage,
  ],

  [Role.Member]: [
    // Core (the audit log is owner/admin only)
    Permission.DashboardRead,
    Permission.SettingsRead,
    Permission.ContentRead,
    // Assets (read + write, no delete)
    Permission.AssetsRead,
    Permission.AssetsWrite,
    Permission.AssetGroupsRead,
    Permission.AssetGroupsWrite,
    Permission.ComponentsRead,
    Permission.ComponentsWrite,
    // Findings (read + write, no delete)
    Permission.FindingsRead,
    Permission.FindingsWrite,
    Permission.FindingsTriage,
    Permission.FindingsStatus,
    Permission.FindingsAssign,
    Permission.FindingsBulkUpdate,
    Permission.FindingsFixApply,
    Permission.FindingsRequest,
    Permission.FindingsComment,
    Permission.FindingsSeverity,
    Permission.ExposuresRead,
    Permission.ExposuresWrite,
    Permission.SuppressionsRead,
    Permission.VulnerabilitiesRead,
    Permission.RemediationRead,
    Permission.RemediationWrite,
    Permission.AutomationsRead,
    // Scans (read + write, no delete)
    Permission.ScansRead,
    Permission.ScansWrite,
    Permission.ScansExecute,
    Permission.ScanProfilesRead,
    Permission.ScanProfilesWrite,
    // Template sources and scanner templates: read only (custom templates
    // are code the sensors run; writing one is owner/admin only)
    Permission.SourcesRead,
    Permission.ToolsRead,
    Permission.TenantToolsRead,
    Permission.TenantToolsWrite,
    Permission.ScannerTemplatesRead,
    Permission.SecretStoreRead,
    Permission.SecretStoreWrite,
    Permission.CIRead,
    // Sensors: read only (creating sensors and their keys is owner/admin only)
    Permission.SensorsRead,
    Permission.CommandsRead,
    Permission.CommandsWrite,
    Permission.ScanZonesRead,
    // Team (read only)
    Permission.TeamRead,
    Permission.MembersRead,
    Permission.GroupsRead,
    Permission.RolesRead,
    // Integrations (read + limited write)
    Permission.IntegrationsRead,
    Permission.ScmConnectionsRead,
    Permission.ScmConnectionsWrite,
    Permission.NotificationsRead,
    Permission.ApiKeysRead,
    Permission.ScanWorkflowsRead,
    Permission.ScanWorkflowsWrite,
    // Settings (read only; billing is owner/admin only)
    Permission.SLARead,
    // Attack Surface (read + write)
    Permission.ScopeRead,
    Permission.ScopeWrite,
    // Validation (legacy)
    Permission.ValidationRead,
    Permission.ValidationWrite,
    // Pentest (read + write, no delete)
    Permission.PentestCampaignsRead,
    Permission.PentestCampaignsWrite,
    Permission.PentestFindingsRead,
    Permission.PentestFindingsWrite,
    Permission.PentestRetestsRead,
    Permission.PentestRetestsWrite,
    Permission.PentestTemplatesRead,
    Permission.PentestTemplatesWrite,
    Permission.PentestReportsWrite,
    // Compliance (read + write, no framework write)
    Permission.ComplianceFrameworksRead,
    Permission.ComplianceAssessmentsRead,
    Permission.ComplianceAssessmentsWrite,
    Permission.ComplianceMappingsRead,
    Permission.ComplianceMappingsWrite,
    // Reports (read + write)
    Permission.ReportsRead,
    Permission.ReportsWrite,
    // Threat Intel (read only)
    Permission.ThreatIntelRead,
    // AI Triage
    Permission.AITriageRead,
    Permission.AITriageTrigger,
    Permission.AIWorkTake,
    Permission.AIKnowledgeRead,
  ],

  // A fixer who also assigns findings and plans tasks
  [Role.FixLead]: [
    Permission.AssetsRead,
    Permission.ComponentsRead,
    Permission.FindingsRead,
    Permission.VulnerabilitiesRead,
    Permission.RemediationRead,
    Permission.SLARead,
    Permission.FindingsComment,
    Permission.FindingsFixApply,
    Permission.FindingsRequest,
    Permission.FindingsAssign,
    Permission.RemediationWrite,
  ],

  // Fixes what is theirs or their team's; decides nothing
  [Role.Fixer]: [
    Permission.AssetsRead,
    Permission.ComponentsRead,
    Permission.FindingsRead,
    Permission.VulnerabilitiesRead,
    Permission.RemediationRead,
    Permission.SLARead,
    Permission.FindingsComment,
    Permission.FindingsFixApply,
    Permission.FindingsRequest,
  ],

  [Role.Viewer]: [
    // Core (the audit log is owner/admin only)
    Permission.DashboardRead,
    Permission.SettingsRead,
    Permission.ContentRead,
    // Assets (read only)
    Permission.AssetsRead,
    Permission.AssetGroupsRead,
    Permission.ComponentsRead,
    // Findings (read only)
    Permission.FindingsRead,
    Permission.ExposuresRead,
    Permission.SuppressionsRead,
    Permission.VulnerabilitiesRead,
    Permission.RemediationRead,
    Permission.AutomationsRead,
    // Scans (read only)
    Permission.ScansRead,
    Permission.ScanProfilesRead,
    Permission.SourcesRead,
    Permission.ToolsRead,
    Permission.TenantToolsRead,
    Permission.ScannerTemplatesRead,
    Permission.SecretStoreRead,
    Permission.CIRead,
    // Sensors (read only)
    Permission.SensorsRead,
    Permission.CommandsRead,
    Permission.ScanZonesRead,
    // Team (read only)
    Permission.TeamRead,
    Permission.MembersRead,
    Permission.GroupsRead,
    Permission.RolesRead,
    // Integrations (read only)
    Permission.IntegrationsRead,
    Permission.ScmConnectionsRead,
    Permission.NotificationsRead,
    Permission.ApiKeysRead,
    Permission.ScanWorkflowsRead,
    // Settings (read only; billing is owner/admin only)
    Permission.SLARead,
    // Attack Surface (read only)
    Permission.ScopeRead,
    // Validation (legacy)
    Permission.ValidationRead,
    // Pentest (read only)
    Permission.PentestCampaignsRead,
    Permission.PentestFindingsRead,
    Permission.PentestRetestsRead,
    Permission.PentestTemplatesRead,
    // Compliance (read only)
    Permission.ComplianceFrameworksRead,
    Permission.ComplianceAssessmentsRead,
    Permission.ComplianceMappingsRead,
    // Reports (read only)
    Permission.ReportsRead,
    // Threat Intel (read only)
    Permission.ThreatIntelRead,
    // AI Triage (read only)
    Permission.AITriageRead,
  ],
}
