/**
 * Every user-visible string goes through `t()` with an English and a
 * Vietnamese value (owner rule). The console still has text written straight
 * into components; this ratchet keeps that count from growing and makes it
 * shrink:
 *
 * - a file that is not in literal-ui-text-debt.json may add no literal text;
 * - a listed file may not go above its count;
 * - a listed file that went below its count must lower it, so the gain is
 *   kept (regenerate with UPDATE_LITERAL_DEBT=1, see below).
 *
 * What counts is decided by literal-ui-text.ts: JSX text, text attributes
 * (title, aria-label, placeholder...), strings shown through JSX expressions,
 * label-like object properties in components, and toast messages (also in
 * hooks and other .ts files). Escape hatch for a real exception: an
 * `i18n-ok: <reason>` comment on the line or the line above.
 *
 * Regenerate the baseline after a clean-up (counts may only go down; the
 * diff is reviewed):
 *   UPDATE_LITERAL_DEBT=1 npx vitest run src/lib/__tests__/literal-ui-text-ratchet.test.ts
 */
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'
import { PROVEN_FALLBACK_TABLES, PROVEN_TRANSLATED_KINDS } from './literal-ui-text-allow'
import { findLiteralUiText, tablesShownRaw, type LiteralFinding } from './literal-ui-text'
import debt from './literal-ui-text-debt.json'

const SRC = join(__dirname, '..', '..')
const DEBT_FILE = join(__dirname, 'literal-ui-text-debt.json')

// Catalogs, generated wire types and tests are not screen text.
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries'])

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP_DIR.has(name) ? [] : sources(path)
    if (
      /\.(test|spec|stories)\.tsx?$/.test(name) ||
      name.endsWith('.d.ts') ||
      /\.generated\.tsx?$/.test(name)
    )
      return []
    return /\.tsx?$/.test(name) ? [path] : []
  })
}

// In plain .ts files only these count: toasts, word tables, helpers that return
// words and validation messages. Other kinds there are data, not screen text.
const PLAIN_TS_KINDS = new Set<LiteralFinding['kind']>([
  'toast',
  'constant',
  'return',
  'validation',
])

/**
 * Findings per file: every kind in components, the kinds of PLAIN_TS_KINDS in
 * .ts. A word table that the code only ever hands to t() as the English
 * fallback is not screen text and is left out.
 */
const tableFindings = new Set<string>()
const usedKinds = new Set<string>()
function census(): Map<string, LiteralFinding[]> {
  const files = sources(SRC)
  const text = new Map(files.map((f) => [f, readFileSync(f, 'utf8')]))
  const found = new Map<string, LiteralFinding[]>()
  const tables = new Set<string>()
  for (const file of files) {
    const all = findLiteralUiText(file, text.get(file)!)
    const hits = file.endsWith('.tsx') ? all : all.filter((f) => PLAIN_TS_KINDS.has(f.kind))
    if (hits.length) found.set(file, hits)
    for (const h of hits) {
      if (!h.table) continue
      tables.add(h.table)
      tableFindings.add(`${relative(SRC, file)}#${h.table}`)
    }
  }
  // A table that is not exported, and has one declaring file, is judged by that file only.
  const decls = new Map<string, { files: Set<string>; exported: boolean }>()
  for (const [file, hits] of found) {
    for (const h of hits) {
      if (!h.table) continue
      const d = decls.get(h.table) ?? { files: new Set<string>(), exported: false }
      d.files.add(file)
      d.exported ||= !!h.exported
      decls.set(h.table, d)
    }
  }
  const local = new Map<string, string>()
  for (const [name, d] of decls)
    if (!d.exported && d.files.size === 1) local.set(name, [...d.files][0])
  const shown = tables.size ? tablesShownRaw(text, tables, local) : new Set<string>()
  const out = new Map<string, LiteralFinding[]>()
  for (const [file, hits] of found) {
    const kept = hits.filter(
      (h) =>
        !h.table ||
        (shown.has(h.table) && !(`${relative(SRC, file)}#${h.table}` in PROVEN_FALLBACK_TABLES))
    )
    const rel = relative(SRC, file)
    const shownKinds = kept.filter((h) => {
      const key = `${rel}#${h.kind}`
      if (!(key in PROVEN_TRANSLATED_KINDS)) return true
      usedKinds.add(key)
      return false
    })
    if (shownKinds.length) out.set(rel, shownKinds)
  }
  return out
}

const baseline = debt as Record<string, number>

// LITERAL_UI_TEXT_REPORT=<file> writes every finding as "file:line kind text"
// (the clean-up list), without touching the baseline.
if (process.env.LITERAL_UI_TEXT_REPORT) {
  writeFileSync(
    process.env.LITERAL_UI_TEXT_REPORT,
    [...census().entries()]
      .flatMap(([file, hits]) => hits.map((h) => `${file}:${h.line} ${h.kind} ${h.text}`))
      .join('\n') + '\n'
  )
}

describe('literal UI text ratchet', () => {
  const found = census()

  if (process.env.UPDATE_LITERAL_DEBT === '1') {
    it('writes the baseline', () => {
      const next = Object.fromEntries(
        [...found.entries()]
          .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
          .map(([file, hits]) => [file, hits.length])
      )
      writeFileSync(DEBT_FILE, JSON.stringify(next, null, 2) + '\n')
    })
    return
  }

  it('adds no literal UI text (use t() with en and vi values)', () => {
    const grown = [...found.entries()]
      .filter(([file, hits]) => hits.length > (baseline[file] ?? 0))
      .map(
        ([file, hits]) =>
          `${file}: ${hits.length} (allowed ${baseline[file] ?? 0})\n` +
          hits.map((h) => `  ${h.line} ${h.kind}: ${h.text}`).join('\n')
      )
    expect(grown, grown.join('\n')).toEqual([])
  })

  it('lists only proven fallback tables that still exist', () => {
    const stale = Object.keys(PROVEN_FALLBACK_TABLES).filter((k) => !tableFindings.has(k))
    expect(stale, 'remove from PROVEN_FALLBACK_TABLES in literal-ui-text-allow.ts').toEqual([])
  })

  it('lists only translated kinds that still exist', () => {
    const stale = Object.keys(PROVEN_TRANSLATED_KINDS).filter((k) => !usedKinds.has(k))
    expect(stale, 'remove from PROVEN_TRANSLATED_KINDS in literal-ui-text-allow.ts').toEqual([])
  })

  it('keeps the baseline tight (lower it when a file got cleaner)', () => {
    const shrunk = Object.entries(baseline)
      .filter(([file, n]) => (found.get(file)?.length ?? 0) < n)
      .map(([file, n]) => `${file}: ${found.get(file)?.length ?? 0} (baseline ${n})`)
    expect(
      shrunk,
      'Run UPDATE_LITERAL_DEBT=1 npx vitest run src/lib/__tests__/literal-ui-text-ratchet.test.ts'
    ).toEqual([])
  })
})

describe('literal UI text finder', () => {
  it('honours the i18n-ok escape on the line and the line above', () => {
    const src = `
      export const A = () => (
        <div>
          <span title="Docker Hub" /> {/* i18n-ok: product name */}
          {/* i18n-ok: code sample */}
          <code aria-label="curl example" />
          <b title="Plain words here" />
        </div>
      )
    `
    expect(findLiteralUiText('x.tsx', src).map((f) => f.text)).toEqual(['title="Plain words here"'])
  })
})
