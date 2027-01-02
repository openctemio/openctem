/**
 * User Tenant Types
 *
 * Type definitions for user's tenant membership API
 */

/**
 * User's role in a tenant
 */
export type TenantRole = 'owner' | 'admin' | 'member' | 'remediation_lead' | 'remediator' | 'viewer'

/**
 * Role permission helpers
 */
export const RolePermissions = {
  canRead: (role: TenantRole): boolean => {
    return ['owner', 'admin', 'member', 'viewer'].includes(role)
  },
  canWrite: (role: TenantRole): boolean => {
    return ['owner', 'admin', 'member'].includes(role)
  },
  canInvite: (role: TenantRole): boolean => {
    return ['owner', 'admin'].includes(role)
  },
  canManageMembers: (role: TenantRole): boolean => {
    return ['owner', 'admin'].includes(role)
  },
  canDelete: (role: TenantRole): boolean => {
    return role === 'owner'
  },
  canManageBilling: (role: TenantRole): boolean => {
    return role === 'owner'
  },
  /**
   * Get role priority (higher = more permissions)
   */
  priority: (role: TenantRole): number => {
    const priorities: Record<TenantRole, number> = {
      owner: 6,
      admin: 5,
      member: 4,
      remediation_lead: 3,
      remediator: 2,
      viewer: 1,
    }
    return priorities[role] || 0
  },
  /**
   * Check if role can assign target role
   */
  canAssignRole: (role: TenantRole, target: TenantRole): boolean => {
    if (role === 'owner') return target !== 'owner'
    if (role === 'admin') return target !== 'owner' && target !== 'admin'
    return false
  },
} as const

/**
 * Tenant with user's role and membership info
 */
export interface TenantMembership {
  id: string
  name: string
  slug: string
  description?: string
  logo_url?: string
  role: TenantRole
  joined_at: string
  created_at: string
  /** The user's own membership (api RFC-058). */
  kind?: 'internal' | 'external'
  /** When an external membership ends. */
  access_expires_at?: string
  /**
   * Why the organization cannot be opened now: suspended, expired,
   * home_access_ended, home_domain_lapsed, trust_revoked or
   * personal_accounts_blocked.
   */
  blocked_reason?: string
  /**
   * A platform administrator suspended the organization itself. Display only:
   * the API refuses its token request whatever this says.
   */
  organization_suspended?: boolean
  /** The organization is deleted at this time; only its owner, who can cancel, gets it. */
  deletion_due_at?: string
}

/**
 * Role display helpers
 */
export const RoleLabels: Record<TenantRole, string> = {
  owner: 'Owner',
  admin: 'Admin',
  member: 'Member',
  remediation_lead: 'Remediation lead',
  remediator: 'Remediator',
  viewer: 'Viewer',
}

export const RoleColors: Record<TenantRole, string> = {
  owner: 'text-purple-600 bg-purple-100',
  admin: 'text-blue-600 bg-blue-100',
  member: 'text-green-600 bg-green-100',
  remediation_lead: 'text-muted-foreground bg-muted',
  remediator: 'text-muted-foreground bg-muted',
  viewer: 'text-gray-600 bg-gray-100',
}
