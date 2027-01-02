/**
 * The built-in roles (owner, admin, member, remediation lead, remediator, viewer) are named and described by
 * the server in English. Their name and description follow the console
 * language here, by slug; a custom role keeps what its author wrote.
 */

import { roleKey } from '@/lib/role-key'

type TFn = (key: string, fallback: string) => string

interface RoleText {
  slug?: string
  name: string
  description?: string
  is_system?: boolean
}

const SYSTEM_ROLE: Record<string, { name: string; description: string }> = {
  owner: { name: 'Owner', description: 'Full access to everything including team management' },
  admin: { name: 'Administrator', description: 'Administrative access to most resources' },
  member: {
    name: 'Member',
    description:
      'Standard member with read/write access to assigned resources. Cannot set the business unit of an asset group.',
  },
  remediation_lead: {
    name: 'Remediation lead',
    description: 'A remediator who also assigns findings and plans remediation tasks',
  },
  remediator: {
    name: 'Remediator',
    description: 'Fixes findings assigned to them or on assets they or their team own',
  },
  viewer: { name: 'Viewer', description: 'Read-only access to assigned resources' },
}

/** The ids of the built-in roles are the same in every installation. */
const SLUG_BY_ID: Record<string, string> = {
  '00000000-0000-0000-0000-000000000001': 'owner',
  '00000000-0000-0000-0000-000000000002': 'admin',
  '00000000-0000-0000-0000-000000000003': 'member',
  '00000000-0000-0000-0000-000000000004': 'viewer',
  '00000000-0000-0000-0000-000000000011': 'remediator',
  '00000000-0000-0000-0000-000000000012': 'remediation_lead',
}

function builtIn(role: RoleText): string | undefined {
  const slug = role.is_system && role.slug ? roleKey(role.slug) : ''
  return Object.hasOwn(SYSTEM_ROLE, slug) ? slug : undefined
}

/** A role's name: a built-in role in the console language, a custom role as named. */
export function roleDisplayName(t: TFn, role: RoleText): string {
  const slug = builtIn(role)
  return slug ? t(`org.systemRole.${slug}`, SYSTEM_ROLE[slug].name) : role.name
}

/** A role's description: a built-in role's in the console language. */
export function roleDisplayDescription(t: TFn, role: RoleText): string | undefined {
  const slug = builtIn(role)
  return slug
    ? t(`org.systemRoleDescription.${slug}`, SYSTEM_ROLE[slug].description)
    : role.description || undefined
}

/** The same for an answer that gives a role as its id and name only. */
export function roleRefDisplayName(t: TFn, ref: { id: string; name: string }): string {
  const slug = SLUG_BY_ID[ref.id]
  return roleDisplayName(t, { ...ref, slug, is_system: !!slug })
}
