/**
 * An empty section, card or panel is drawn by the shared `EmptyState`
 * (decision D4, `web/docs/ui-style-contract.md`, "Empty"): a small icon, a
 * short title, one line on why and at most one action. A section that writes
 * its own sentence instead ("No active session.", "No rules: ...") looks
 * different from its neighbour on the same page, and a card holding only that
 * sentence reads as a hollow box. The 2026-12-07 review found the same page
 * using `EmptyState` for one section and a bare sentence for the next.
 *
 * The hand-built shape: a `<p>` or `<div>` whose only child is one message
 * whose key names an empty state (last segment `empty…`, `none…`, `no<Thing>`,
 * or ending in `Empty` / `None`):
 *
 *   <p className="text-sm text-muted-foreground">{t('x.noSessions', 'No active session.')}</p>
 *
 * Both apps are scanned (`web/src`, and `web/console/src` listed as
 * `console/src/...`). A ratchet keeps the debt from growing and makes it shrink:
 * - a file not in the baseline may add none;
 * - a listed file may not go above its count;
 * - a listed file that went below its count must lower it (regenerate with
 *   UPDATE_EMPTY_SECTION_DEBT=1, the diff is reviewed):
 *   UPDATE_EMPTY_SECTION_DEBT=1 npx vitest run src/lib/__tests__/empty-section-ratchet.test.ts
 *
 * Escape hatch for a sentence that is not an empty section (a result under its
 * own figure, a hint inside a form field): `empty-state-ok: <reason>` on the
 * line of the element or the line above it.
 */
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'
import debt from './empty-section-debt.json'

const SRC = join(__dirname, '..', '..')
const WEB = join(SRC, '..')
const CONSOLE_SRC = join(WEB, 'console', 'src')
const DEBT_FILE = join(__dirname, 'empty-section-debt.json')
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries', 'node_modules'])

/** A `<p>`/`<div>` holding one `t('key', ...)` call and nothing else. */
const LONE_MESSAGE = /<(p|div)\b[^<>]*>\s*\{\s*t\(\s*['"]([\w.]+)['"][^<]*?\}\s*<\/\1>/g
/** The key's last segment names an empty state. */
const EMPTY_KEY = /^(?:empty|none|no[A-Z])|(?:Empty|None)$/

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP_DIR.has(name) ? [] : sources(path)
    if (/\.(test|spec|stories)\.tsx?$/.test(name) || name.endsWith('.d.ts')) return []
    return name.endsWith('.tsx') ? [path] : []
  })
}

/** Lines (1-based) where an empty section is a hand-written sentence. */
export function handBuiltEmpties(source: string): number[] {
  const lines = source.split('\n')
  const out: number[] = []
  for (const m of source.matchAll(LONE_MESSAGE)) {
    const last = m[2].split('.').pop() ?? ''
    if (!EMPTY_KEY.test(last)) continue
    const line = source.slice(0, m.index).split('\n').length
    const near = `${lines[line - 2] ?? ''}\n${lines[line - 1] ?? ''}`
    if (near.includes('empty-state-ok')) continue
    out.push(line)
  }
  return out
}

/** Tenant files keep their `web/src`-relative key; console files start `console/src/`. */
function key(file: string): string {
  return file.startsWith(CONSOLE_SRC) ? relative(WEB, file) : relative(SRC, file)
}

function census(): Map<string, number[]> {
  const out = new Map<string, number[]>()
  for (const root of [SRC, CONSOLE_SRC].filter((d) => existsSync(d)))
    for (const file of sources(root)) {
      if (root === SRC && file.startsWith(CONSOLE_SRC)) continue
      const hits = handBuiltEmpties(readFileSync(file, 'utf8'))
      if (hits.length) out.set(key(file), hits)
    }
  return out
}

describe('hand-built empty section finder', () => {
  it('finds a lone empty-state sentence in a paragraph or a div', () => {
    // The shapes the 2026-12-07 review reported.
    expect(
      handBuiltEmpties(`<p className="text-sm text-muted-foreground">
  {t('admin.users.noSessions', 'No active session.')}
</p>`)
    ).toEqual([1])
    expect(
      handBuiltEmpties(
        `x\n<p className="text-sm">{t('admin.instanceZones.empty')}</p>\n<div className="p-4">{t('a.events.none', 'None, {n} left')}</div>`
      )
    ).toEqual([2, 3])
    expect(
      handBuiltEmpties(
        `<p className="text-body">{t('admin.privateNetworks.consoleNone', 'No range.')}</p>`
      )
    ).toEqual([1])
  })

  it('leaves the shared component, mixed paragraphs, other keys and marked lines alone', () => {
    expect(handBuiltEmpties(`<EmptyState title={t('a.empty', 'No rules yet')} />`)).toEqual([])
    expect(handBuiltEmpties(`<p>{t('a.hint', 'Pick a team')}</p>`)).toEqual([])
    expect(handBuiltEmpties(`<p>{t('a.notice', 'Notice')}</p>`)).toEqual([])
    expect(
      handBuiltEmpties(`<p>{t('a.none', 'None.')} <Link href="/x">{t('a.add', 'Add')}</Link></p>`)
    ).toEqual([])
    expect(
      handBuiltEmpties(`// empty-state-ok: a result under its count
<p>{t('a.noneReachable', 'None reachable.')}</p>`)
    ).toEqual([])
  })
})

describe('hand-built empty section ratchet', () => {
  const found = census()
  const baseline = debt as Record<string, number>

  if (process.env.UPDATE_EMPTY_SECTION_DEBT === '1') {
    it('writes the baseline', () => {
      const next = Object.fromEntries(
        [...found.entries()]
          .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
          .map(([f, hits]) => [f, hits.length])
      )
      writeFileSync(DEBT_FILE, JSON.stringify(next, null, 2) + '\n')
    })
    return
  }

  it('adds no hand-built empty section (use EmptyState)', () => {
    const grown = [...found.entries()]
      .filter(([f, hits]) => hits.length > (baseline[f] ?? 0))
      .map(
        ([f, hits]) =>
          `${f}: ${hits.length} (allowed ${baseline[f] ?? 0}) at lines ${hits.join(', ')}`
      )
    expect(grown, grown.join('\n')).toEqual([])
  })

  it('keeps the baseline tight (lower it when a file got cleaner)', () => {
    const shrunk = Object.entries(baseline)
      .filter(([f, n]) => (found.get(f)?.length ?? 0) < n)
      .map(([f, n]) => `${f}: ${found.get(f)?.length ?? 0} (baseline ${n})`)
    expect(
      shrunk,
      'Run UPDATE_EMPTY_SECTION_DEBT=1 npx vitest run src/lib/__tests__/empty-section-ratchet.test.ts'
    ).toEqual([])
  })
})
