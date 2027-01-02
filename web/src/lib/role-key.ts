/**
 * The keys of the built-in roles, in the one place that knows two of them were
 * renamed (server/docs/specs/role-keys.md). The API answers with the new keys;
 * audit entries and notices written before keep the old ones.
 */
const RENAMED: Readonly<Record<string, string>> = {
  fixer: 'remediator',
  fix_lead: 'remediation_lead',
}

/** The key the pages work with, for either key of a role; any other text as it is. */
export function roleKey(key: string): string {
  return Object.hasOwn(RENAMED, key) ? RENAMED[key] : key
}

/**
 * A built-in role's name in the reader's language, for either key. A key the
 * page does not know (a newer server) shows the name the server gave, or the
 * key itself.
 */
export function roleName(
  t: (key: string, fallback: string) => string,
  key: string,
  serverName?: string
): string {
  return t(`org.role.${roleKey(key)}`, serverName || key)
}
