import type { Permission } from '../types'

/**
 * The permissions for AI as the role pages group them. One the server adds later
 * and that is not named here stands under Manage, so it is never missing.
 */
const USE = ['ai_triage:trigger', 'ai_triage:read', 'ai_work:take']
const KNOWLEDGE = ['ai_knowledge:read', 'ai_knowledge:manage']
const MANAGE = [
  'ai_settings:read',
  'ai_settings:limit',
  'ai_access:manage',
  'ai_connections:manage',
]

export const AI_PERMISSIONS = [...USE, ...KNOWLEDGE, ...MANAGE]

/** The server's module that holds them. */
export const AI_MODULE = 'ai_triage'

export type AIPermissionGroupId = 'use' | 'knowledge' | 'manage'

export function groupAIPermissions(
  permissions: Permission[]
): { id: AIPermissionGroupId; permissions: Permission[] }[] {
  const pick = (ids: string[]) => ids.flatMap((id) => permissions.find((p) => p.id === id) ?? [])
  const others = permissions.filter((p) => !AI_PERMISSIONS.includes(p.id))
  return [
    { id: 'use' as const, permissions: pick(USE) },
    { id: 'knowledge' as const, permissions: pick(KNOWLEDGE) },
    { id: 'manage' as const, permissions: [...pick(MANAGE), ...others] },
  ].filter((g) => g.permissions.length > 0)
}

/** Whether a role lets somebody use AI, so the list of who can use it matters. */
export const usesAI = (ids: string[]) => ids.some((id) => USE.includes(id))
