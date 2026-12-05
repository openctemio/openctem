/**
 * How a finding reads, the same text in the list, the drawer, the triage view
 * and the finding's page (one helper, so they never disagree):
 *
 * - displayTitle: drops a leading "pkg: " the title repeats right after it
 *   ("django: Django SQL injection" → "Django SQL injection"), names a
 *   secret by its kind and file ("Generic API Key in app/settings.py"), and
 *   uses a SAST message instead of a rule slug. It reads only fields every
 *   one of those views has (no package record, which the list does not
 *   load), and it never re-cases or reorders the scanner's words: "libc6:
 *   glibc ld.so …" stays as written.
 * - userTags: the tags people set, without the scanner artefacts importers
 *   add (the tool name, the finding type, the scanned file).
 *
 * The stored title and tags stay the scanner's: search, dedup and tickets use
 * them.
 */

import { defaultT, type TFn } from '@/features/assets/lib/default-t'
import type { FindingDetail } from '../types'

type TitleInput = Pick<FindingDetail, 'title' | 'source' | 'filePath' | 'ruleName' | 'message'>

const PKG_PREFIX = /^([A-Za-z0-9@/._-]{1,80}):\s+([\s\S]+)$/
const DISTRO_PREFIX =
  /^(python|python3|golang|go|node|nodejs|ruby|rubygem|php|perl|rust|java|lib)-/i

function sameName(a: string, b: string): boolean {
  const norm = (s: string) => s.toLowerCase().replace(DISTRO_PREFIX, '').replace(/[-_.]/g, '')
  return norm(a) === norm(b)
}

/**
 * Drops a leading "<package>: " when the words right after it name the same
 * package ("django: Django SQL injection"). Any other prefix stays: it may be
 * the only place the title names the package ("libc6: glibc ld.so …").
 */
function stripRepeatedPrefix(title: string): string {
  let out = title
  for (let i = 0; i < 3; i++) {
    const m = PKG_PREFIX.exec(out)
    if (!m) break
    const rest = m[2].trim()
    const firstWord = rest.split(/[\s:]/)[0] ?? ''
    if (!sameName(m[1], firstWord)) break
    out = rest
  }
  return out
}

const SECRET_TITLE = /^(?:detected|found)\s+(?:an?\s+)?(.+?)(?:,|\.|$)/i

export function displayTitle(f: TitleInput, t: TFn = defaultT): string {
  const raw = (f.title ?? '').trim()
  if (!raw) return raw
  if (f.source === 'secret' && f.filePath) {
    const m = SECRET_TITLE.exec(raw)
    if (m && m[1].length <= 60) {
      return t('findings.display.secretIn', '{secret} in {file}', {
        secret: m[1].trim(),
        file: f.filePath,
      })
    }
  }
  if (f.source === 'sast' && f.message && f.ruleName && raw === f.ruleName) {
    const first = f.message
      .split(/(?<=[.!?])\s/)[0]
      ?.trim()
      .replace(/\.$/, '')
    if (first && first.length <= 140) return first
  }
  return stripRepeatedPrefix(raw)
}

const ARTEFACT_TAGS = new Set([
  'secret',
  'misconfiguration',
  'vulnerability',
  'sast',
  'sca',
  'iac',
  'dast',
])

export function userTags(
  f: Pick<FindingDetail, 'tags' | 'toolName' | 'filePath' | 'source' | 'findingType'>
): string[] {
  const drop = new Set(
    [f.toolName, f.filePath, f.source, f.findingType]
      .filter((x): x is string => !!x)
      .map((x) => x.toLowerCase())
  )
  return (f.tags ?? []).filter((tag) => {
    const k = tag.toLowerCase()
    return !drop.has(k) && !ARTEFACT_TAGS.has(k)
  })
}
