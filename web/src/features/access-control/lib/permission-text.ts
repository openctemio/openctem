/**
 * The words of a permission on the roles pages. The server names every
 * permission in English; a permission listed here follows the console
 * language, any other keeps the server's words.
 */

import { AI_MODULE, AI_PERMISSIONS } from './ai-permissions'

type TFn = (key: string, fallback: string) => string

interface PermissionText {
  id: string
  name: string
  description?: string
}

const TRANSLATED = new Set([
  ...AI_PERMISSIONS,
  'findings:credentials:read',
  'findings:credentials:write',
  'findings:credentials:reveal',
])

const keyOf = (id: string) => id.replace(/:/g, '.')

export function permissionDisplayName(t: TFn, p: PermissionText): string {
  return TRANSLATED.has(p.id) ? t(`common.permission.code.${keyOf(p.id)}`, p.name) : p.name
}

/** One line that says what the permission opens. */
export function permissionDisplayDescription(t: TFn, p: PermissionText): string {
  const own = p.description ?? ''
  return TRANSLATED.has(p.id) ? t(`common.permission.opens.${keyOf(p.id)}`, own) : own
}

/** The name of a module of permissions: the one for AI holds more than triage. */
export function moduleDisplayName(t: TFn, m: { id: string; name: string }): string {
  return m.id === AI_MODULE ? t('org.roleAI.title', 'AI') : m.name
}

/** Whether a permission answers a search, by the words shown or the server's. */
export function permissionMatches(t: TFn, p: PermissionText, query: string): boolean {
  return [p.id, p.name, permissionDisplayName(t, p), permissionDisplayDescription(t, p)].some((s) =>
    s.toLowerCase().includes(query)
  )
}
