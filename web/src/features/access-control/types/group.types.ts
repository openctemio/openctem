/**
 * Group Types for Access Control
 *
 * Groups (Teams) are used to organize users and control access to assets.
 * Groups determine which assets' data users can see (data scoping).
 * Feature permissions come from Roles, not Groups.
 */

import type { TeamAccess } from './team-access.types'

/**
 * Group type classification (aligned with backend)
 */
export type GroupType = 'security_team' | 'team' | 'department' | 'project' | 'external'

/**
 * Member role within a group (aligned with backend)
 */
export type GroupMemberRole = 'owner' | 'lead' | 'member'

/**
 * Group entity
 */
export interface Group {
  id: string
  tenant_id: string
  slug: string
  name: string
  description: string
  group_type: GroupType
  // Alias for backward compatibility in UI
  type?: GroupType
  is_active?: boolean
  created_at: string
  updated_at: string
  // Computed fields from API
  member_count?: number
  asset_count?: number
  /** List only: the access the team carries. `all_assets`: it sees every asset, whatever asset_count says. */
  access?: TeamAccess
  /**
   * Single team only: up to 20 members outside the organization (external
   * members) or service accounts. While any is in the team it carries no
   * full-data role (TEAM_EXTERNAL_FULL_DATA).
   */
  outside_members?: OutsideMember[]
  /** Single team only: it carries a full-data role, so nobody outside the organization can join. */
  carries_full_data?: boolean
}

/** A team member outside the organization, or a service account. */
export interface OutsideMember {
  user_id: string
  name?: string
  service?: boolean
}

/**
 * Group member - a user's membership in a group
 */
export interface GroupMember {
  id: string // May be missing in flat response
  group_id: string // May be missing
  user_id: string
  role: GroupMemberRole
  joined_at: string
  added_by?: string
  added_by_name?: string
  /** When the membership ends (RFC-050 W22); absent means it does not. */
  expires_at?: string
  expiry_reason?: string
  /** Outside the organization (external member) or a service account. */
  outside?: boolean
  service?: boolean
  // Backend standard response fields
  name: string
  email: string
  avatar_url?: string
  // Legacy/Alternative fields (keep for safety)
  user_name?: string
  user_email?: string
  user_avatar_url?: string
  user?: {
    id: string
    email: string
    name: string
    avatar_url?: string
  }
}

/**
 * Group with full details including members
 */
export interface GroupWithDetails extends Group {
  members: GroupMember[]
  assets?: GroupAsset[]
}

/**
 * Asset ownership type (aligned with backend)
 * - primary: Main owner, full access, primary responsibility
 * - secondary: Co-owner, full access, shared responsibility
 * - stakeholder: View access, receives critical notifications only
 * - informed: No direct access, receives summary notifications only
 */
export type AssetOwnershipType = 'primary' | 'secondary' | 'stakeholder' | 'informed'

export interface GroupAsset {
  id: string
  group_id: string
  asset_id: string
  ownership_type: AssetOwnershipType
  assigned_at: string
  assigned_by: string
  // Populated from asset
  asset?: {
    id: string
    name: string
    type: string
    status: string
  }
}

/**
 * Input types for API operations
 */
export interface CreateGroupInput {
  slug: string
  name: string
  description?: string
  group_type: GroupType
  /** Access the team carries, set in the same request (needs the right to hand out roles). */
  access?: { presets: string[]; scope_mode: 'specific' | 'all_assets' }
}

export interface UpdateGroupInput {
  slug?: string
  name?: string
  description?: string
  group_type?: GroupType
}

export interface AddGroupMemberInput {
  user_id: string
  role: GroupMemberRole
  /** RFC 3339; required on an external team, at most 365 days ahead. */
  expires_at?: string
  expiry_reason?: string
}

/** Sets, moves or clears (null) when a team membership ends. */
export interface SetGroupMemberExpiryInput {
  expires_at: string | null
  reason?: string
}

/**
 * A custom role bound to a team: every member holds it while in the team
 * (api research/58). `privileged` roles carry an administrator-level
 * permission; only an owner changes such a team.
 */
export interface GroupRoleBinding {
  role_id: string
  name: string
  privileged: boolean
  /** The role belongs to the team's access settings (presets), not to a person. */
  managed?: boolean
  created_by?: string
  created_at: string
}

export interface UpdateGroupMemberInput {
  role: GroupMemberRole
}

export interface AssignAssetInput {
  asset_id: string
  ownership_type: AssetOwnershipType
}

/**
 * Filter options for listing groups
 */
export interface GroupFilters {
  type?: GroupType
  search?: string
  /** Page size; the API's default without it. */
  limit?: number
}

/**
 * Group type display configuration (aligned with backend)
 */
export const GroupTypeConfig: Record<
  GroupType,
  {
    label: string
    description: string
    color: string
    bgColor: string
  }
> = {
  security_team: {
    label: 'Security Team',
    description: 'Teams focused on security operations (SOC, AppSec, Pentest, etc.)',
    color: 'text-purple-500',
    bgColor: 'bg-purple-500/10',
  },
  team: {
    label: 'Team',
    description: 'General teams for organizing users and asset access',
    color: 'text-blue-500',
    bgColor: 'bg-blue-500/10',
  },
  department: {
    label: 'Department',
    description: 'Organizational departments for company structure',
    color: 'text-emerald-500',
    bgColor: 'bg-emerald-500/10',
  },
  project: {
    label: 'Project',
    description: 'Project-specific teams for temporary initiatives',
    color: 'text-orange-500',
    bgColor: 'bg-orange-500/10',
  },
  external: {
    label: 'External',
    description: 'External partners, vendors, or contractors',
    color: 'text-amber-500',
    bgColor: 'bg-amber-500/10',
  },
}

/**
 * Member role display configuration (aligned with backend)
 */
export const MemberRoleConfig: Record<
  GroupMemberRole,
  {
    label: string
    description: string
    color: string
    bgColor: string
  }
> = {
  owner: {
    label: 'Owner',
    description: 'Can manage team members and settings',
    color: 'text-orange-500',
    bgColor: 'bg-orange-500/20',
  },
  lead: {
    label: 'Lead',
    description: 'Can manage team members',
    color: 'text-blue-500',
    bgColor: 'bg-blue-500/20',
  },
  member: {
    label: 'Member',
    description: 'Regular team member',
    color: 'text-gray-500',
    bgColor: 'bg-gray-500/20',
  },
}
