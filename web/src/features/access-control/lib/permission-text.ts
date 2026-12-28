/**
 * The words of a permission on the roles pages. The server names every
 * permission in English; a permission listed here follows the console
 * language, any other keeps the server's words.
 */

type TFn = (key: string, fallback: string) => string

interface PermissionText {
  id: string
  name: string
  description?: string
}

const TRANSLATED = new Set([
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
