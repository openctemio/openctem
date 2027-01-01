/** What the commands call this server on the person's machine. */
export const SERVER_NAME = 'openctem'

/** Leaves room for "mcp__<name>__<tool>", which AI services cut off at 64 characters. */
const MAX_LENGTH = 32

type Organization = { id: string; slug: string }

const shortened = (o: Organization) => `${SERVER_NAME}-${o.slug}`.slice(0, MAX_LENGTH)

/**
 * The name for one of several organizations, so that each has its own
 * connection beside the others. Undefined for a person with only one.
 */
export function serverNameFor(
  current: Organization | null | undefined,
  all: readonly Organization[] | undefined
): string | undefined {
  if (!current || !all || all.length < 2) return undefined
  const name = shortened(current)
  const taken = all.some((o) => o.id !== current.id && shortened(o) === name)
  const full = taken ? `${name.slice(0, MAX_LENGTH - 9)}-${current.id.slice(0, 8)}` : name
  return full.replace(/-+$/, '')
}
