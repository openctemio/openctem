/**
 * A list of records is drawn by the shared `DataTable` (column kinds, search,
 * phone cards, the row menu `DataTableRowActions`). A list built by hand gets
 * none of that: the 2026-12-07 review found settings lists drawn as a stack of
 * framed cards with inline Edit and trash buttons, whose text column shrank to
 * 20 px on a phone, and raw tables that never turn into phone cards.
 *
 * Three shapes count, per file, in the tenant app (`web/src`) and the console
 * (`web/console/src`, listed as `console/src/...`):
 * - a `<Card` with a `key=`: one card per item of a mapped list;
 * - a raw `<table` element;
 * - the kit's bare `<Table` (from `@/components/ui/table`) used by a page or
 *   feature instead of `DataTable`.
 *
 * The baseline (`hand-built-list-debt.json`) only falls:
 * - a file not in the baseline may add none;
 * - a listed file may not go above its count;
 * - a listed file that went below its count must lower it (regenerate with
 *   UPDATE_HAND_BUILT_LIST_DEBT=1, the diff is reviewed):
 *   UPDATE_HAND_BUILT_LIST_DEBT=1 npx vitest run src/lib/__tests__/hand-built-list-ratchet.test.ts
 *
 * Escape hatch for a real exception (a grid of choices, a key/value table in
 * a document): `hand-built-list-ok: <reason>` on the line of the element.
 */
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, relative, sep } from 'node:path'
import { describe, expect, it } from 'vitest'
import debt from './hand-built-list-debt.json'

const SRC = join(__dirname, '..', '..')
const WEB = join(SRC, '..')
const CONSOLE_SRC = join(WEB, 'console', 'src')
const DEBT_FILE = join(__dirname, 'hand-built-list-debt.json')
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries', 'node_modules'])
/** The shared parts that are the table: the kit and DataTable itself. */
const OWNERS = [
  join(SRC, 'components', 'ui') + sep,
  join(SRC, 'features', 'shared', 'components', 'data-table') + sep,
]

const KIT_TABLE_IMPORT = /from\s+['"]@\/components\/ui\/table['"]/

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP_DIR.has(name) ? [] : sources(path)
    if (/\.(test|spec|stories)\.tsx?$/.test(name) || name.endsWith('.d.ts')) return []
    return name.endsWith('.tsx') ? [path] : []
  })
}

/** 1-based line of a string offset. */
function lineAt(source: string, offset: number): number {
  return source.slice(0, offset).split('\n').length
}

/** Lines (1-based) where a list is built by hand instead of with DataTable. */
export function handBuiltLists(source: string): number[] {
  const lines = source.split('\n')
  const hits = new Set<number>()
  const add = (offset: number) => {
    const n = lineAt(source, offset)
    if (!lines[n - 1].includes('hand-built-list-ok')) hits.add(n)
  }
  // A card per mapped item: `<Card key=...` (attributes may span lines).
  for (const m of source.matchAll(/<Card\b[^>]*?\bkey=/g)) add(m.index)
  for (const m of source.matchAll(/<table\b/g)) add(m.index)
  if (KIT_TABLE_IMPORT.test(source)) for (const m of source.matchAll(/<Table\b/g)) add(m.index)
  return [...hits].sort((a, b) => a - b)
}

/** Tenant files keep their `web/src`-relative key; console files start `console/src/`. */
function key(file: string): string {
  return file.startsWith(CONSOLE_SRC) ? relative(WEB, file) : relative(SRC, file)
}

function census(): Map<string, number[]> {
  const out = new Map<string, number[]>()
  const roots = [SRC, CONSOLE_SRC].filter((d) => existsSync(d))
  for (const root of roots)
    for (const file of sources(root)) {
      if (root === SRC && file.startsWith(CONSOLE_SRC)) continue
      if (OWNERS.some((o) => file.startsWith(o))) continue
      const hits = handBuiltLists(readFileSync(file, 'utf8'))
      if (hits.length) out.set(key(file), hits)
    }
  return out
}

describe('hand-built list finder', () => {
  it('finds a card per item, a raw table and the bare kit table, and nothing else', () => {
    // The shapes the 2026-12-07 review reported (report templates, checklists).
    expect(handBuiltLists('{rows.map((r) => (\n  <Card key={r.id}>\n')).toEqual([2])
    expect(handBuiltLists('<Card\n  key={r.id}\n  data-testid="x"\n>')).toEqual([1])
    expect(handBuiltLists('<table className="w-full">')).toEqual([1])
    expect(
      handBuiltLists("import { Table, TableRow } from '@/components/ui/table'\n<Table>\n<TableRow>")
    ).toEqual([2])
    // One card that is not a list item, a DataTable and a kit-free <Table> name.
    expect(handBuiltLists('<Card>\n  <CardContent key={x} />')).toEqual([])
    expect(handBuiltLists('<Card className="p-4">{rows.map((r) => <p key={r} />)}</Card>')).toEqual(
      []
    )
    expect(handBuiltLists('<DataTable columns={c} data={d} />')).toEqual([])
    expect(handBuiltLists("import { Table } from './my-table'\n<Table rows={r} />")).toEqual([])
    expect(
      handBuiltLists('<table> {/* hand-built-list-ok: a key/value block in a report */}')
    ).toEqual([])
  })
})

describe('hand-built list ratchet', () => {
  const found = census()
  const baseline = debt as Record<string, number>

  if (process.env.UPDATE_HAND_BUILT_LIST_DEBT === '1') {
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

  it('adds no hand-built list (use DataTable with column kinds and DataTableRowActions)', () => {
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
      'Run UPDATE_HAND_BUILT_LIST_DEBT=1 npx vitest run src/lib/__tests__/hand-built-list-ratchet.test.ts'
    ).toEqual([])
  })
})
