/**
 * The name a client keeps a connection under. One organization: openctem.
 * Several: openctem-<short name>, so the connections do not overwrite each
 * other. The short name is cut to 20 characters because clients put the server
 * name into each tool name. A repeat gets a number, in id order.
 */
interface NamedOrganization {
  id: string
  slug: string
}

export const DEFAULT_NAME = 'openctem'
const MAX_SHORT_NAME = 20

function shortName(slug: string): string {
  return slug
    .normalize('NFD')
    .replace(/\p{M}/gu, '')
    .toLowerCase()
    .replace(/đ/g, 'd')
    .replace(/[^a-z0-9]+/g, '-')
    .slice(0, MAX_SHORT_NAME)
    .replace(/^-+|-+$/g, '')
}

export function connectionName(org: NamedOrganization, all: NamedOrganization[]): string {
  if (all.length < 2) return DEFAULT_NAME
  const taken = new Set<string>()
  for (const one of [...all].sort((a, b) => a.id.localeCompare(b.id))) {
    const base = `${DEFAULT_NAME}-${shortName(one.slug) || 'org'}`
    let name = base
    for (let n = 2; taken.has(name); n++) name = `${base}-${n}`
    taken.add(name)
    if (one.id === org.id) return name
  }
  return DEFAULT_NAME
}
