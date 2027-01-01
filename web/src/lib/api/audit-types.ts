/**
 * Audit Log API Types
 *
 * TypeScript types for Audit Log functionality
 * API endpoint: /api/v1/audit-logs
 */

import { SEVERITY_BADGE_SOFT } from '@/lib/severity-colors'
import { humanizeIdentifier } from '@/lib/humanize-identifier'

// ============================================
// VALUE OBJECTS
// ============================================

// ----------------------------------------------------------------------------
// Sensor events before and after the sensor rename
//
// RFC-023 §9.5 (server/docs/rfcs/RFC-023-sensor-rename-contract.md §5).
// New events are sensor.* on resource type "sensor" with sensor_* metadata.
// Rows written before the upgrade keep the old action prefix, resource type and
// metadata keys (the HISTORICAL_SENSOR_* constants below) for good:
// the audit log is hash-chained, so history is never rewritten. The API returns
// each row as written (a sensor filter also matches the old spelling), so the
// UI maps the old spelling onto the new one before labelling anything.
// ----------------------------------------------------------------------------

export const SENSOR_AUDIT_VERBS = [
  'created',
  'updated',
  'deleted',
  'activated',
  'deactivated',
  'revoked',
  'key_regenerated',
  'key_renewed',
  'key_renewal_refused',
  'identity_cloned',
  'job_refused_local_policy',
  'commands_released',
  'connected',
  'disconnected',
] as const
export type SensorAuditVerb = (typeof SENSOR_AUDIT_VERBS)[number]

/** Action prefix of sensor events written before the rename. */
export const HISTORICAL_SENSOR_ACTION_PREFIX = 'agent.'
/** Resource type of sensor events written before the rename. */
export const HISTORICAL_SENSOR_RESOURCE_TYPE = 'agent'
/** Metadata key prefix (type, id, name) of events written before the rename. */
export const HISTORICAL_SENSOR_METADATA_PREFIX = 'agent_'

const SENSOR_ACTION_PREFIX = 'sensor.'
const SENSOR_METADATA_PREFIX = 'sensor_'
const HISTORICAL_SENSOR_METADATA_KEYS = new Set(['type', 'id', 'name'])

/** Current name of an audit action: a pre-rename sensor action maps onto sensor.*. */
export function canonicalAuditAction<T extends string>(action: T): T {
  return (
    action.startsWith(HISTORICAL_SENSOR_ACTION_PREFIX)
      ? SENSOR_ACTION_PREFIX + action.slice(HISTORICAL_SENSOR_ACTION_PREFIX.length)
      : action
  ) as T
}

/** Current name of an audit resource type (the historical one -> "sensor"). */
export function canonicalAuditResourceType<T extends string>(resourceType: T): T {
  return (resourceType === HISTORICAL_SENSOR_RESOURCE_TYPE ? 'sensor' : resourceType) as T
}

/** Current name of an audit metadata key (historical type/id/name keys -> sensor_*). */
export function canonicalAuditMetadataKey(key: string): string {
  if (!key.startsWith(HISTORICAL_SENSOR_METADATA_PREFIX)) return key
  const rest = key.slice(HISTORICAL_SENSOR_METADATA_PREFIX.length)
  return HISTORICAL_SENSOR_METADATA_KEYS.has(rest) ? SENSOR_METADATA_PREFIX + rest : key
}

/**
 * Audit action types - maps to backend audit.Action
 */
export type AuditAction =
  // User actions
  | 'user.created'
  | 'user.updated'
  | 'user.deleted'
  | 'user.suspended'
  | 'user.activated'
  | 'user.deactivated'
  | 'user.login'
  | 'user.logout'
  // Tenant actions
  | 'tenant.created'
  | 'tenant.updated'
  | 'tenant.deleted'
  | 'tenant.settings_updated'
  // Membership actions
  | 'member.added'
  | 'member.removed'
  | 'member.role_changed'
  // Invitation actions
  | 'invitation.created'
  | 'invitation.accepted'
  | 'invitation.deleted'
  | 'invitation.expired'
  // Repository actions
  | 'repository.created'
  | 'repository.updated'
  | 'repository.deleted'
  | 'repository.archived'
  // Component actions
  | 'component.created'
  | 'component.updated'
  | 'component.deleted'
  // Vulnerability actions
  | 'vulnerability.created'
  | 'vulnerability.updated'
  | 'vulnerability.deleted'
  // Finding actions
  | 'finding.created'
  | 'finding.updated'
  | 'finding.deleted'
  | 'finding.status_changed'
  | 'finding.triaged'
  | 'finding.assigned'
  | 'finding.unassigned'
  | 'finding.reviewer_set'
  | 'finding.reviewer_cleared'
  | 'finding.commented'
  | 'finding.bulk_updated'
  | 'finding.duplicate_marked'
  | 'finding.location_changed'
  | 'finding.issue_unlinked'
  | 'finding.bounty_report_changed'
  | 'finding.severity_changed'
  | 'finding.severity_requested'
  | 'finding.severity_request_closed'
  // Branch actions
  | 'branch.created'
  | 'branch.updated'
  | 'branch.deleted'
  | 'branch.scanned'
  | 'branch.set_default'
  // SLA Policy actions
  | 'sla_policy.created'
  | 'sla_policy.updated'
  | 'sla_policy.deleted'
  | 'saved_view.created'
  | 'saved_view.updated'
  | 'saved_view.deleted'
  // Scan actions
  | 'scan.started'
  | 'scan.completed'
  | 'scan.failed'
  // Security actions
  | 'auth.failed'
  | 'permission.denied'
  | 'token.revoked'
  // Settings actions
  | 'settings.updated'
  // Data actions
  | 'data.exported'
  | 'data.imported'
  // Sensor actions, and the spelling rows written before the rename carry
  | `sensor.${SensorAuditVerb}`
  | `${typeof HISTORICAL_SENSOR_ACTION_PREFIX}${SensorAuditVerb}`
  // Scan zone actions (RFC-023)
  | 'scan_zone.created'
  | 'scan_zone.updated'
  | 'scan_zone.deleted'
  | 'scan_zone.sensor_assigned'
  | 'scan_zone.sensor_unassigned'
  // Scope, tool and scanner template changes (RFC-040)
  | 'scope_target.created'
  | 'scope_target.updated'
  | 'scope_target.deleted'
  | 'scope_target.activated'
  | 'scope_target.deactivated'
  | 'scope_target.replaced'
  | 'scope_target.provider_moved'
  | 'scope_target.provider_kept'
  | 'scope_exclusion.created'
  | 'scope_exclusion.updated'
  | 'scope_exclusion.deleted'
  | 'scope_exclusion.activated'
  | 'scope_exclusion.deactivated'
  | 'scope_exclusion.approved'
  | 'scope_exclusion.rejected'
  | 'scope_exclusion.effects_applied'
  | 'asset.out_of_scope'
  | 'asset.back_in_scope'
  | 'suppression_rule.approved'
  | 'suppression_rule.self_approved'
  | 'suppression_rule.created'
  | 'control_test.result_recorded'
  | 'exposure.disposition_requested'
  | 'exposure.disposition_approved'
  | 'exposure.disposition_self_approved'
  | 'exposure.disposition_rejected'
  | 'exposure.disposition_decided_alone'
  | 'exposure.severity_changed'
  | 'easm_seed.created'
  | 'easm_seed.updated'
  | 'easm_seed.deleted'
  | 'report_schedule.created'
  | 'report_schedule.activated'
  | 'report_schedule.deleted'
  | 'report_schedule.deactivated'
  | 'tool.created'
  | 'tool.updated'
  | 'tool.deleted'
  | 'tool.activated'
  | 'tool.deactivated'
  | 'tool.config_updated'
  | 'tool.config_deleted'
  | 'scanner_template.created'
  | 'scanner_template.updated'
  | 'scanner_template.deprecated'
  | 'scanner_template.deleted'
  // Remediation campaigns (Mobilization "tasks")
  | 'remediation_campaign.created'
  | 'remediation_campaign.updated'
  | 'remediation_campaign.status_changed'
  | 'remediation_campaign.deleted'
  | 'remediation_campaign.migrated'
  // Configuration changes (audited with a before/after diff)
  | 'invitation.resent'
  | 'scim_token.created'
  | 'scim_token.revoked'
  | 'storage_config.updated'
  | 'integration.created'
  | 'integration.updated'
  | 'integration.deleted'
  | 'integration.enabled'
  | 'integration.disabled'
  | 'integration.disconnected'
  | 'integration.credentials_changed'
  | 'integration.webhook_secret_read'
  | 'integration.webhook_secret_rotated'
  | 'notification_outbox.retried'
  | 'notification_outbox.deleted'
  | 'priority_rule.created'
  | 'priority_rule.updated'
  | 'priority_rule.deleted'
  | 'scope_rule.created'
  | 'scope_rule.updated'
  | 'scope_rule.deleted'
  | 'assignment_rule.created'
  | 'assignment_rule.updated'
  | 'assignment_rule.deleted'
  // Exploration: the next steps the platform plans on an asset
  | 'exploration.lead_opened'
  | 'exploration.lead_approved'
  | 'exploration.lead_dismissed'
  | 'exploration.lead_state_changed'
  | 'exploration.lead_verdict'

/**
 * Resource types - maps to backend audit.ResourceType
 */
export type AuditResourceType =
  | 'user'
  | 'tenant'
  | 'membership'
  | 'invitation'
  | 'repository'
  | 'branch'
  | 'component'
  | 'vulnerability'
  | 'finding'
  | 'finding_comment'
  | 'sla_policy'
  | 'saved_view'
  | 'scan'
  | 'asset'
  | 'settings'
  | 'token'
  | 'sensor'
  | 'scan_zone'
  | 'scope_target'
  | 'scope_exclusion'
  | 'suppression_rule'
  | 'control_test'
  | 'exposure'
  | 'easm_seed'
  | 'report_schedule'
  | 'tool'
  | 'scanner_template'
  | 'remediation_campaign'
  | 'integration'
  | 'scim_token'
  | 'storage_config'
  | 'notification_outbox'
  | 'priority_rule'
  | 'scope_rule'
  | 'assignment_rule'
  | 'exploration_lead'
  | typeof HISTORICAL_SENSOR_RESOURCE_TYPE

/**
 * Audit result - maps to backend audit.Result
 */
export type AuditResult = 'success' | 'failure' | 'denied'

/**
 * Audit severity - maps to backend audit.Severity
 */
export type AuditSeverity = 'low' | 'medium' | 'high' | 'critical'

// ============================================
// ENTITIES
// ============================================

/**
 * Changes object for tracking before/after values
 */
export interface AuditChanges {
  before?: Record<string, unknown>
  after?: Record<string, unknown>
}

/**
 * Audit log entity - maps to backend AuditLogResponse
 */
export interface AuditLog {
  id: string
  tenant_id?: string
  actor_id?: string
  actor_email: string
  /** The platform administrator of a support session, whom an owner gave access. */
  actor_name?: string
  actor_ip?: string
  action: AuditAction
  resource_type: AuditResourceType
  resource_id: string
  resource_name?: string
  changes?: AuditChanges
  result: AuditResult
  severity: AuditSeverity
  message: string
  metadata?: Record<string, unknown>
  request_id?: string
  timestamp: string
}

// ============================================
// HELPERS
// ============================================

/**
 * Audit actions whose label is not just their words: the event reads better
 * phrased differently, or the identifier uses an internal term. Every other
 * action is labelled by `humanizeIdentifier` ("sso.change_requested" ->
 * "SSO change requested"). Sentence case, like every console label.
 */
const ACTION_LABEL_OVERRIDES: Record<string, string> = {
  'ci_run.secrets_found': 'CI run found new secrets',
  'tenant.leaked_key_check_changed': 'Leaked key checking turned on or off',
  'compliance.assessment_updated': 'Control assessment updated',
  'compliance.finding_mapped': 'Finding mapped to a control',
  'compliance.finding_unmapped': 'Finding removed from a control',
  'ctem_cycle.profile_unlinked': 'Attacker profile removed from a CTEM cycle',
  'ctem_cycle.profiles_linked': 'Attacker profiles linked to a CTEM cycle',
  'ctem_cycle.updated': 'CTEM cycle edited',
  'asset_relationship.suggestion_dismissed': 'Relationship suggestion dismissed',
  'asset_relationship.suggestion_updated': 'Relationship suggestion type changed',
  'asset_relationship.suggestions_generated': 'Relationship suggestions generated',
  'ai_settings.evidence_allowed': 'AI model gets what scanners recorded',
  'ai_settings.loosening_refused': 'Loosening AI settings refused',
  'ai_settings.evidence_stopped': 'AI model no longer gets what scanners recorded',
  'mcp_settings.details_on': 'AI applications may read details of findings',
  'mcp_settings.details_off': 'AI applications no longer read details of findings',
  'mcp.key_refused': 'MCP API key refused at another address',
  'mcp_grant.details_allowed': 'Details of findings allowed for an AI application',
  'member.offboarded': 'Member removed from the organization',
  'mcp_grant.details_removed': 'Details of findings taken from an AI application',
  'mcp_grant.details_limit_reached': 'AI applications read as many findings as allowed in an hour',
  'mcp_grant.reach_widened': 'MCP connection now reads what its person reads',
  'ai_settings.real_data_allowed': 'Real data allowed for your AI model',
  'ai_settings.real_data_stopped': 'AI model masked again',
  'ai_settings.real_secrets_allowed': 'Secret values allowed for your AI model',
  'ai_check.changed': 'AI check changed',
  'ai_check.continued': 'AI check continued',
  'ai_check.created': 'AI check created',
  'ai_check.decided': 'Findings decided from an AI check',
  'ai_check.paused': 'AI check paused',
  'ai_check.run': 'AI check of the rest started',
  'ai_check.started': 'AI check trial started',
  'ai_check.stopped': 'AI check stopped',
  'ai_check.taken_over': 'AI check taken over',
  'ai_check.finished': 'AI check finished',
  'ai_settings.auto_triage_updated': 'Automatic AI check settings updated',
  'ai_triage.budget_exhausted': 'AI check budget exhausted',
  'ai_triage.bulk_requested': 'AI check requested for several findings',
  'ai_triage.canceled': 'AI check canceled',
  'ai_triage.completed': 'AI check completed',
  'ai_triage.failed': 'AI check failed',
  'ai_triage.needs_review': 'AI check needs review',
  'ai_triage.rate_limited': 'AI check rate limited',
  'ai_triage.requested': 'AI check requested',
  'ai_triage.started': 'AI check started',
  'ai_triage.token_limit_exceeded': 'AI check token limit exceeded',
  'ai_triage.answer_looked': 'Looked at an AI answer',
  'ai_triage.queue_continued': 'AI work continued',
  'ai_triage.queue_paused': 'AI work paused',
  'ai_work.given': 'Work given to an AI agent',
  'ai_work.stopped': 'Work of an AI agent stopped',
  'mcp_agent.described': 'AI agent said what it can do',
  'mcp_agent.kinds_agreed': 'Kinds of work for an AI agent changed',
  'business_service.asset_linked': 'Asset linked to business service',
  'business_service.asset_unlinked': 'Asset unlinked from business service',
  'business_service.updated': 'Business service changed',
  'business_unit.asset_added': 'Asset added to business unit',
  'business_unit.asset_removed': 'Asset removed from business unit',
  'business_unit.updated': 'Business unit changed',
  'auth.failed': 'Authentication failed',
  // One verb for taking a request back: the action value keeps its name.
  'content_package.request_canceled': 'Content package request withdrawn',
  'finding_approval.canceled': 'Finding approval request withdrawn',
  'scan_approval.canceled': 'Scan approval request withdrawn',
  'asset.provider_addresses_moved': 'Provider shared addresses folded into names',
  'asset.provider_addresses_restored': 'Provider shared addresses restored',
  'auth.refresh_grace': 'Refresh token accepted again within the grace period',
  'ci_trust_config.new_repositories_decided': 'CI trust new repositories decided',
  'ci_trust_config.repository_auto_approved': 'CI trust project accepted automatically',
  'scope_target.provider_kept': 'Provider shared addresses kept in scope',
  'findings.open_work_recounted': 'Past open counts split into work and informational',
  'web_endpoints.backfilled': 'Web endpoints recorded from findings',
  'scope_target.provider_moved': 'Provider shared addresses moved out of scope',
  'finding.bulk_updated': 'Findings bulk updated',
  'campaign.group_added': 'Campaign group added',
  'campaign.group_removed': 'Campaign group removed',
  'campaign.group_role_changed': 'Campaign group role changed',
  'finding.bulk_dismissed': 'Findings dismissed in bulk',
  'finding.bulk_dismiss_undone': 'Bulk dismissal undone',
  'finding_approval.batch_member_rejected': 'Finding left out of an approval batch',
  'finding_approval.batch_self_approved': 'Finding approval batch approved by its requester',
  'finding.duplicate_marked': 'Finding marked duplicate',
  'finding.location_changed': 'Finding service location changed',
  'finding.issue_unlinked': 'Finding taken out of a same-issue group',
  'finding.bounty_report_changed': 'Finding bug-bounty report changed',
  'finding.keep_open_ended': 'Finding no longer kept open',
  'finding.sla_corrected': 'SLA deadlines corrected',
  'finding.severity_changed': 'Finding severity changed',
  'finding.severity_requested': 'Finding severity change requested',
  'finding.severity_request_closed': 'Finding severity request closed',
  'branch.set_default': 'Default branch set',
  'sensor.key_regenerated': 'Sensor API key regenerated',
  'sensor.key_renewed': 'Sensor API key renewed',
  'sensor.key_renewal_refused': 'Sensor API key renewal refused',
  'sensor.identity_cloned': 'Sensor key used by two processes',
  'sensor.job_refused_local_policy': 'Sensor refused a job (local policy)',
  // Revoking or disabling a sensor re-queues or fails the jobs it held
  'sensor.commands_released': 'Sensor jobs taken back (revoked or disabled)',
  'scan_zone.sensor_assigned': 'Sensor assigned to scan zone',
  'scan_zone.sensor_unassigned': 'Sensor unassigned from scan zone',
  'scope_exclusion.created': 'Scope exclusion requested',
  'suppression_rule.self_approved': 'Suppression rule self-approved by owner',
  'suppression_rule.created': 'Suppression rule created',
  'exposure.disposition_requested': 'Exposure disposition requested',
  'exposure.disposition_approved': 'Exposure disposition approved by a second approver',
  'exposure.disposition_self_approved': 'Exposure disposition self-approved by owner',
  'exposure.disposition_rejected': 'Exposure disposition rejected',
  'exposure.disposition_decided_alone': 'Exposure disposition decided by one person',
  'exposure.severity_changed': 'Exposure severity changed',
  'easm_seed.created': 'EASM seed added',
  'easm_seed.updated': 'EASM seed changed',
  'easm_seed.deleted': 'EASM seed removed',
  'tool.config_updated': 'Tool configuration updated',
  'tool.config_deleted': 'Tool configuration reset',
  'storage_config.updated': 'Evidence storage changed',
  'integration.webhook_secret_read': 'Webhook secret viewed',
  'integration.webhook_secret_rotated': 'Webhook secret rotated',
  'ticket.status_no_rule': 'Jira status with no mapping rule',
  'remediation_campaign.epic_done': 'Campaign epic marked done',
  'notification_outbox.retried': 'Notification retried',
  'notification_outbox.deleted': 'Notification deleted',
  // A lead is a "next step" in the console.
  'exploration.lead_opened': 'Exploration question asked',
  'exploration.lead_approved': 'Exploration step approved',
  'exploration.lead_dismissed': 'Exploration step dismissed',
  'exploration.lead_state_changed': 'Exploration step state changed',
  'exploration.lead_verdict': 'Exploration step answered',
  'asset.restored': 'Deleted asset restored',
  'asset.kept_hidden': 'Assets seen again kept hidden',
  'asset.owner_confirmed': 'Owner confirmed an asset',
  'asset.owner_disputed': 'Owner said an asset is not theirs',
  'tenant.work_email_updated': 'Personal email setting updated',
  'tenant.owner_confirmation_updated': 'Owner confirmation settings updated',
  'sso.owner_setup_changed': 'Owners setting up sign-in changed',
  'sso.connection_turned_off': 'Sign-in connection turned off by the platform',
  'auth.setup_code_requested': 'Setup code requested by email',
  'platform_user.setup_code_issued': 'Setup code issued',
  'sso.draft_saved': 'Sign-in setup saved',
  'sso.draft_tested': 'Sign-in setup tested',
  'sso.draft_sent_back': 'Sign-in setup sent back',
  'sso.draft_discarded': 'Sign-in setup discarded',
  'sso.locked': 'Sign-in connections locked by the platform',
  'sso.unlocked': 'Sign-in connections unlocked by the platform',
  'integration.disconnected': 'Integration disconnected, history kept',
  'platform.setting_changed': 'Setting changed by a platform administrator',
}

/**
 * Display label for an audit action, the one used wherever an action is
 * shown (audit log, account activity, sensor activity). A sensor event
 * written before the sensor rename reads the same as a new one. Pass `t` where
 * the label is shown, so it reads in the reader's language.
 */
export function getActionLabel(
  action: AuditAction | string,
  t?: (key: string, fallback: string) => string
): string {
  const canonical = canonicalAuditAction(action)
  const english = ACTION_LABEL_OVERRIDES[canonical] ?? humanizeIdentifier(canonical)
  // Every known action has an `auditLog.action.<action>` key in en and vi;
  // an action the console does not know yet reads in English.
  return t ? t(`auditLog.action.${canonical}`, english) : english
}

/**
 * Get severity badge color class
 */
export function getSeverityColor(severity: AuditSeverity): string {
  const colors: Record<AuditSeverity, string> = {
    low: SEVERITY_BADGE_SOFT.low,
    medium: SEVERITY_BADGE_SOFT.medium,
    high: SEVERITY_BADGE_SOFT.high,
    critical: SEVERITY_BADGE_SOFT.critical,
  }
  return colors[severity] || colors.low
}

/**
 * Get result badge color class
 */
export function getResultColor(result: AuditResult): string {
  const colors: Record<AuditResult, string> = {
    success: 'bg-success/10 text-success',
    failure: 'bg-destructive/10 text-destructive',
    denied: 'bg-warning/10 text-warning',
  }
  return colors[result] || colors.success
}

/**
 * Get action category from action string
 */
export function getActionCategory(action: AuditAction): string {
  const [category] = action.split('.')
  return category
}
