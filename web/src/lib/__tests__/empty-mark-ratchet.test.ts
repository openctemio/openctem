/**
 * An empty value is drawn by one component: `EmptyCell` in a table cell or a
 * key/value list, `EmptyState` for an empty section (decision D4). A mark
 * written by hand ("-", "—") looks different from its neighbour: Scan runs
 * showed Duration "-" beside Findings "—" on the same row.
 *
 * This ratchet keeps the hand-written marks from growing and makes them
 * shrink:
 * - a file not in empty-mark-debt.json may add none;
 * - a listed file may not go above its count;
 * - a listed file that went below its count must lower it (regenerate with
 *   UPDATE_EMPTY_MARK_DEBT=1, the diff is reviewed):
 *   UPDATE_EMPTY_MARK_DEBT=1 npx vitest run src/lib/__tests__/empty-mark-ratchet.test.ts
 *
 * What counts: a dash or em dash as JSX text (`>—<`, `>-<`) or as a fallback
 * value (`?? '-'`, `|| '—'`, `? '—' :`, `: '-'`). Escape hatch for a real
 * exception (a dash that is not an empty value): `empty-mark-ok: <reason>` on
 * the line.
 */
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'
import debt from './empty-mark-debt.json'

const SRC = join(__dirname, '..', '..')
const DEBT_FILE = join(__dirname, 'empty-mark-debt.json')
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries'])

const JSX_MARK = />\s*[-—–]\s*</
const FALLBACK_MARK = /(\?\?|\|\||\?|:)\s*['"`][-—–]['"`]/

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP_DIR.has(name) ? [] : sources(path)
    if (/\.(test|spec|stories)\.tsx?$/.test(name) || name.endsWith('.d.ts')) return []
    return name.endsWith('.tsx') ? [path] : []
  })
}

/** Lines (1-based) that draw an empty value by hand. */
export function emptyMarks(source: string): number[] {
  return source
    .split('\n')
    .flatMap((line, i) =>
      !line.includes('empty-mark-ok') && (JSX_MARK.test(line) || FALLBACK_MARK.test(line))
        ? [i + 1]
        : []
    )
}

function census(): Map<string, number[]> {
  const out = new Map<string, number[]>()
  for (const file of sources(SRC)) {
    const hits = emptyMarks(readFileSync(file, 'utf8'))
    if (hits.length) out.set(relative(SRC, file), hits)
  }
  return out
}

const baseline = debt as Record<string, number>

describe('empty mark finder', () => {
  it('finds a dash drawn as an empty value, and nothing else', () => {
    expect(emptyMarks("<span>{d ? d.text : '-'}</span>")).toEqual([1])
    expect(emptyMarks('<span>—</span>')).toEqual([1])
    expect(emptyMarks("const v = x ?? '—'")).toEqual([1])
    expect(emptyMarks('<EmptyCell />')).toEqual([])
    expect(emptyMarks('const range = `${a} - ${b}`')).toEqual([])
    expect(emptyMarks("<span>{'-'}</span> {/* empty-mark-ok: a minus sign */}")).toEqual([])
  })
})

describe('empty mark ratchet', () => {
  const found = census()

  if (process.env.UPDATE_EMPTY_MARK_DEBT === '1') {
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

  it('adds no hand-written empty mark (use EmptyCell or EmptyState)', () => {
    const grown = [...found.entries()]
      .filter(([file, hits]) => hits.length > (baseline[file] ?? 0))
      .map(
        ([file, hits]) =>
          `${file}: ${hits.length} (allowed ${baseline[file] ?? 0}) at lines ${hits.join(', ')}`
      )
    expect(grown, grown.join('\n')).toEqual([])
  })

  it('keeps the baseline tight (lower it when a file got cleaner)', () => {
    const shrunk = Object.entries(baseline)
      .filter(([file, n]) => (found.get(file)?.length ?? 0) < n)
      .map(([file, n]) => `${file}: ${found.get(file)?.length ?? 0} (baseline ${n})`)
    expect(
      shrunk,
      'Run UPDATE_EMPTY_MARK_DEBT=1 npx vitest run src/lib/__tests__/empty-mark-ratchet.test.ts'
    ).toEqual([])
  })
})
