/**
 * Audit Log Types
 *
 * Type definitions for audit log viewing
 */

import { severityStyleParts } from '@/lib/severity-colors'
import { getActionLabel } from '@/lib/api/audit-types'

// ============================================
// AUDIT LOG TYPES
// ============================================

export type AuditAction =
  | 'user.created'
  | 'user.updated'
  | 'user.suspended'
  | 'user.deleted'
  | 'member.added'
  | 'member.removed'
  | 'member.role_changed'
  | 'invitation.created'
  | 'invitation.accepted'
  | 'invitation.expired'
  | 'invitation.cancelled'
  | 'tenant.created'
  | 'tenant.updated'
  | 'tenant.deleted'
  | 'settings.updated'
  | 'auth.login'
  | 'auth.logout'
  | 'auth.failed'
  | 'permission.denied'
  | string

export type AuditResult = 'success' | 'failure' | 'denied'
export type AuditSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical'

export type AuditResourceType =
  | 'user'
  | 'tenant'
  | 'membership'
  | 'invitation'
  | 'token'
  | 'settings'
  | 'asset'
  | 'project'
  | 'finding'
  | string

export interface AuditChanges {
  /** The values before the change, by field path ("security.mfa_required"). */
  before?: Record<string, unknown>
  /** The values after it. A field on one side only was added or removed. */
  after?: Record<string, unknown>
}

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
// API RESPONSE TYPES
// ============================================

export interface AuditLogListResponse {
  data: AuditLog[]
  total: number
  page: number
  per_page: number
  total_pages: number
}

export interface AuditStatsResponse {
  total_logs: number
  logs_by_action: Record<string, number>
  logs_by_result: Record<string, number>
  recent_actions: AuditLog[]
}

// ============================================
// FILTER TYPES
// ============================================

export interface AuditLogFilters {
  actor_id?: string
  action?: string[]
  resource_type?: string[]
  resource_id?: string
  result?: AuditResult[]
  severity?: AuditSeverity[]
  since?: string
  until?: string
  search?: string
  /** 1-based page number, as the API expects. Convert a table pageIndex with toAuditApiPage. */
  page?: number
  per_page?: number
  sort_by?: string
  sort_order?: 'asc' | 'desc'
  exclude_system?: boolean
}

// ============================================
// DISPLAY CONFIG
// ============================================

export const RESULT_DISPLAY: Record<
  AuditResult,
  { label: string; color: string; bgColor: string }
> = {
  success: { label: 'Success', color: 'text-success', bgColor: 'bg-success/15' },
  failure: { label: 'Failure', color: 'text-destructive', bgColor: 'bg-destructive/15' },
  denied: { label: 'Denied', color: 'text-warning', bgColor: 'bg-warning/15' },
}

export const SEVERITY_DISPLAY: Record<
  AuditSeverity,
  { label: string; color: string; bgColor: string }
> = {
  info: { label: 'Info', ...severityStyleParts('info') },
  low: { label: 'Low', ...severityStyleParts('low') },
  medium: { label: 'Medium', ...severityStyleParts('medium') },
  high: { label: 'High', ...severityStyleParts('high') },
  critical: { label: 'Critical', ...severityStyleParts('critical') },
}

export const ACTION_CATEGORIES: Record<string, { label: string; icon: string }> = {
  user: { label: 'User', icon: 'User' },
  member: { label: 'Member', icon: 'Users' },
  invitation: { label: 'Invitation', icon: 'Mail' },
  tenant: { label: 'Team', icon: 'Building' },
  settings: { label: 'Settings', icon: 'Settings' },
  auth: { label: 'Authentication', icon: 'Key' },
  permission: { label: 'Permission', icon: 'Shield' },
}

// Helper to get action category
export function getActionCategory(action: string): string {
  const parts = action.split('.')
  return parts[0] || 'other'
}

// Label for an audit action: one source for every audit view.
export function formatAction(
  action: string,
  t?: (key: string, fallback: string) => string
): string {
  return getActionLabel(action, t)
}
