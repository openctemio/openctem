/**
 * The words of a permission on the roles pages. The server names every
 * permission in English; a permission listed here follows the console
 * language, any other keeps the server's words.
 */

import { AI_EARLIER_NAMES, AI_SEARCH_NAMES } from './ai-permissions'

type TFn = (key: string, fallback: string) => string

interface PermissionText {
  id: string
  name: string
  description?: string
}

const TRANSLATED = new Set([
  ...Object.keys(AI_SEARCH_NAMES),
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

/** Whether a search text finds the permission: by name, key or description. */
export function permissionMatches(t: TFn, p: PermissionText, search: string): boolean {
  const query = search.trim().toLowerCase()
  return [
    p.id,
    p.name,
    p.description ?? '',
    permissionDisplayName(t, p),
    permissionDisplayDescription(t, p),
    ...(AI_SEARCH_NAMES[p.id] ?? []),
    AI_EARLIER_NAMES[p.id] ?? '',
  ].some((text) => text.toLowerCase().includes(query))
}
