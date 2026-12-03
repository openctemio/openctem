import { isCveId } from '@/features/vulnerabilities/lib/vuln-page'

/**
 * The connecting word between a leading CVE id and the product in a finding
 * title ("CVE-2026-1234 in jackson-databind 2.9", "CVE-2026-1234 affecting x",
 * "CVE-2026-1234: x"). Anything else after the id is not a connector, so the
 * title is left whole.
 */
const CONNECTOR = '(?:\\s+(?:in|on|affecting|for)\\s+|\\s*[:\\u2013\\u2014-]\\s+)'

/**
 * A list row shows the CVE id once. Many finding titles start with it
 * ("CVE-2026-1234 in jackson-databind 2.9") and the row also carries the
 * CVE as its own id chip, so the repeated id only cost the product name its
 * width. When the title starts with the finding's own CVE and a connector,
 * this returns the rest (the product, which is what tells two rows apart);
 * otherwise the title unchanged. A title that is only the CVE id, or one
 * that holds it elsewhere, is never cut. The caller keeps the full title for
 * the tooltip and the accessible name.
 */
export function titleWithoutCve(
  title: string | null | undefined,
  cve: string | null | undefined
): string {
  const full = title ?? ''
  const id = (cve ?? '').trim()
  if (!id || !isCveId(id)) return full
  const escaped = id.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const m = new RegExp(`^\\s*${escaped}${CONNECTOR}(\\S[\\s\\S]*)$`, 'i').exec(full)
  return m ? m[1].trim() : full
}
