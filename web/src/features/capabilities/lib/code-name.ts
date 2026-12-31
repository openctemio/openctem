import { foldDiacritics } from '@/lib/utils'

/** The longest code name the API accepts. */
export const CODE_NAME_MAX = 50

/** The API's rule (server/pkg/domain/capability/entity.go, nameRegex). */
const CODE_NAME = /^[a-z][a-z0-9-]*[a-z0-9]$/

/** Names the API keeps for the platform (entity.go, reservedNames). */
const RESERVED = new Set(['admin', 'system', 'platform', 'root', 'all', 'any', 'none', 'null'])

/**
 * The code name made from a display name, in the form the API accepts: letters
 * lose their marks first, everything else becomes a hyphen ("Năng lực thử" is
 * "nang-luc-thu"). Empty when no letter or digit is left.
 */
export function codeNameFrom(displayName: string): string {
  const slug = foldDiacritics(displayName)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .replace(/^(?=[0-9])/, 'cap-') // a name starts with a letter
  return slug.slice(0, CODE_NAME_MAX).replace(/-+$/, '')
}

/** What the API would refuse about a code name, or null when it accepts it. */
export function codeNameProblem(name: string): 'length' | 'form' | 'reserved' | null {
  if (name.length < 2 || name.length > CODE_NAME_MAX) return 'length'
  if (!CODE_NAME.test(name)) return 'form'
  if (RESERVED.has(name)) return 'reserved'
  return null
}
