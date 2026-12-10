/**
 * Two ways a table wastes its width while it cuts a value (ui-style-contract,
 * "Column sizing by content"):
 *
 * - A whole value declared as free text. A column with no kind, or `kind:
 *   'text'`, may end in an ellipsis; a chip, a status, a date or a relative
 *   time must not ("False positi…", "Sep 23, 20…"). A `text` column whose
 *   cell draws a badge, a status chip, a relative time or a formatted date
 *   declares the kind of that value instead (`status`, `date`,
 *   `datetime-recent`, ...).
 * - A table with a row action and no row name. The spare width of a table
 *   goes to its one `name` column (or the column marked `primary`); without
 *   one it goes to the row's end, so hundreds of px sit empty before the row
 *   menu while the values beside them are cut. Two name columns split the
 *   role. A table whose columns include a row action (`id: 'actions'`, or a
 *   column of kind `actions` / `decisions`) has exactly one.
 *
 * Tables written before these rules are listed in column-role-debt.json with
 * their count; a file that is not listed has none, a listed file never goes
 * above its count, and a file that went below lowers it (regenerate with
 * UPDATE_COLUMN_ROLE_DEBT=1 and review the diff: counts only go down).
 *
 *   UPDATE_COLUMN_ROLE_DEBT=1 npx vitest run src/features/shared/components/data-table/__tests__/column-role-ratchet.test.ts
 */
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'
import { KIND_LAYOUT } from '../column-meta'
import debt from './column-role-debt.json'

const WEB = join(__dirname, '..', '..', '..', '..', '..', '..')
const ROOTS = [join(WEB, 'src'), join(WEB, 'console', 'src')].filter((d) => existsSync(d))
const DEBT_FILE = join(__dirname, 'column-role-debt.json')
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries', 'node_modules'])

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP_DIR.has(name) ? [] : sources(path)
    if (/\.(test|spec|stories)\.tsx?$/.test(name) || name.endsWith('.d.ts')) return []
    return /\.tsx?$/.test(name) ? [path] : []
  })
}

/** Index of the unmatched `open` bracket before `at`, or -1. */
function openerBefore(text: string, at: number, open: string, close: string): number {
  let depth = 0
  for (let i = at - 1; i >= 0; i--) {
    const c = text[i]
    if (c === close) depth++
    else if (c === open) {
      if (depth === 0) return i
      depth--
    }
  }
  return -1
}

/** Index of the innermost unmatched bracket of any type before `at`, or -1. */
function anyOpenerBefore(text: string, at: number): number {
  let depth = 0
  for (let i = at - 1; i >= 0; i--) {
    const c = text[i]
    if (c === ')' || c === ']' || c === '}') depth++
    else if (c === '(' || c === '[' || c === '{') {
      if (depth === 0) return i
      depth--
    }
  }
  return -1
}

/** The text from the bracket at `open` to its match (or the text's end). */
function spanFrom(text: string, open: number): string {
  const o = text[open]
  const c = o === '{' ? '}' : o === '[' ? ']' : ')'
  let depth = 0
  for (let i = open; i < text.length; i++) {
    if (text[i] === o) depth++
    else if (text[i] === c && --depth === 0) return text.slice(open, i + 1)
  }
  return text.slice(open)
}

const KINDS = new Set(Object.keys(KIND_LAYOUT))
const COLUMN_KEY_RE = /\b(?:accessorKey|accessorFn|cell|id):/
const ACTIONS_ID_RE = /\bid:\s*['"]actions['"]/

interface Column {
  /** Where the column object starts. */
  at: number
  /** The array literal that holds it (-1: none). */
  table: number
  /** Its own `meta.kind`, or undefined. */
  kind?: string
  primary: boolean
  /** The column holds the row's controls. */
  rowAction: boolean
  /** Its `cell:` renderer and everything after it in the object. */
  cell: string
}

/** The column's own meta object (not a nested one in its cell). */
function metaOf(obj: string): string {
  const m = /\bmeta:\s*\{/.exec(obj)
  return m ? spanFrom(obj, m.index + m[0].length - 1) : ''
}

/** Column definitions of a file that types DataTable columns. */
function columnsOf(text: string): Column[] {
  if (!/\bColumnDef\b/.test(text)) return []
  const starts = new Set<number>()
  for (const m of text.matchAll(/\bheader:\s|\bid:\s*['"]actions['"]/g)) {
    const open = openerBefore(text, m.index, '{', '}')
    if (open < 0) continue
    const obj = spanFrom(text, open)
    if (m[0].startsWith('header') ? COLUMN_KEY_RE.test(obj) : /\bcell:/.test(obj)) starts.add(open)
  }
  let previous = -1
  return [...starts]
    .sort((a, b) => a - b)
    .map((at) => {
      const obj = spanFrom(text, at)
      // A column straight in an array literal belongs to that array; one added
      // by a call (`cols.push({ ... })`) or kept in its own variable belongs to
      // the table of the column before it.
      const table =
        text[anyOpenerBefore(text, at)] === '[' ? openerBefore(text, at, '[', ']') : previous
      previous = table
      const meta = metaOf(obj)
      const kind = /\bkind:\s*['"]([\w-]+)['"]/.exec(meta)?.[1]
      const cellAt = obj.search(/\bcell:/)
      return {
        at,
        table,
        kind: kind && KINDS.has(kind) ? kind : undefined,
        primary: /\bprimary:\s*true\b/.test(meta),
        rowAction:
          ACTIONS_ID_RE.test(obj.slice(0, cellAt < 0 ? undefined : cellAt)) ||
          kind === 'actions' ||
          kind === 'decisions',
        cell: cellAt < 0 ? '' : obj.slice(cellAt),
      }
    })
}

/** A cell that draws a whole value: a chip, a status, a relative time or a date. */
const WHOLE_VALUE_RE =
  /<(?:StatusChip|TonePill|RelativeTime|\w*Badge)\b|\b(?:formatDate\w*|formatDateTime\w*|formatRelativeTime|formatDistance\w*|relative)\(|\.toLocale(?:Date|Time)String\(/

/** Columns of kind `text` (declared or by default) whose cell draws a whole value. */
function wholeValuesAsText(text: string): number {
  return columnsOf(text).filter(
    (c) =>
      !c.rowAction && (c.kind === undefined || c.kind === 'text') && WHOLE_VALUE_RE.test(c.cell)
  ).length
}

/** Tables with a row action and not exactly one `name` / `primary` column. */
function tablesWithoutOneName(text: string): number {
  const tables = new Map<number, Column[]>()
  for (const c of columnsOf(text)) tables.set(c.table, [...(tables.get(c.table) ?? []), c])
  let n = 0
  for (const cols of tables.values()) {
    if (!cols.some((c) => c.rowAction)) continue
    const names = cols.filter((c) => c.kind === 'name' || c.primary).length
    if (names !== 1) n++
  }
  return n
}

type Debt = Record<'wholeValueAsText' | 'tableWithoutOneName', Record<string, number>>

function census(): Debt {
  const out: Debt = { wholeValueAsText: {}, tableWithoutOneName: {} }
  for (const root of ROOTS) {
    for (const file of sources(root)) {
      if (file.includes('/features/shared/components/data-table/')) continue
      const text = readFileSync(file, 'utf8')
      const rel = relative(WEB, file)
      const w = wholeValuesAsText(text)
      if (w > 0) out.wholeValueAsText[rel] = w
      const t = tablesWithoutOneName(text)
      if (t > 0) out.tableWithoutOneName[rel] = t
    }
  }
  return out
}

const baseline = debt as Debt

describe('column role ratchet', () => {
  it('finds a chip, a date or a relative time in a text column', () => {
    const cols = `const c: ColumnDef<R>[] = [
      { accessorKey: 'n', header: 'N', meta: { kind: 'name' }, cell: () => <b /> },
      { accessorKey: 't', header: 'T', meta: { kind: 'text' }, cell: () => <TypeBadge /> },
      { accessorKey: 'd', header: 'D', cell: ({ row }) => formatDateSafe(row.original.d) },
      { accessorKey: 's', header: 'S', meta: { kind: 'status' }, cell: () => <StatusChip /> },
      { accessorKey: 'x', header: 'X', meta: { kind: 'text' }, cell: () => <CellText /> },
    ]`
    expect(wholeValuesAsText(cols)).toBe(2)
  })

  it('finds a table with a row action and no name column, or two', () => {
    const none = `const c: ColumnDef<R>[] = [
      { accessorKey: 'a', header: 'A', meta: { kind: 'status' }, cell: () => null },
      { id: 'actions', meta: { kind: 'actions' }, cell: () => <Menu items={[{ id: 'x' }]} /> },
    ]`
    expect(tablesWithoutOneName(none)).toBe(1)
    const one = none.replace("kind: 'status'", "kind: 'name'")
    expect(tablesWithoutOneName(one)).toBe(0)
    const primary = none.replace("kind: 'status' }", "kind: 'asset', primary: true }")
    expect(tablesWithoutOneName(primary)).toBe(0)
    const two = one.replace(
      '{ id: ',
      "{ accessorKey: 'b', header: 'B', meta: { kind: 'name' }, cell: () => null },\n{ id: "
    )
    expect(tablesWithoutOneName(two)).toBe(1)
    // A table with no row action is not held to it.
    expect(tablesWithoutOneName(none.replace(/\{ id: 'actions'.*\n/, ''))).toBe(0)
  })

  it('counts each table of a file on its own', () => {
    const text = `const a: ColumnDef<R>[] = [
      { accessorKey: 'n', header: 'N', meta: { kind: 'name' }, cell: () => null },
      { id: 'actions', cell: () => null },
    ]
    const b: ColumnDef<R>[] = [
      { accessorKey: 'w', header: 'W', cell: () => null },
      { id: 'actions', cell: () => null },
    ]`
    expect(tablesWithoutOneName(text)).toBe(1)
  })

  it('counts a row action pushed onto the columns with their table', () => {
    const text = `const cols: ColumnDef<R>[] = [
      { accessorKey: 'n', header: 'N', meta: { kind: 'name' }, cell: () => null },
    ]
    if (canEdit) cols.push({ id: 'actions', meta: { kind: 'actions' }, cell: () => null })`
    expect(tablesWithoutOneName(text)).toBe(0)
  })

  const found = census()

  if (process.env.UPDATE_COLUMN_ROLE_DEBT === '1') {
    it('writes the baseline', () => {
      const bare = Object.keys(baseline.wholeValueAsText ?? {}).length === 0
      for (const rule of ['wholeValueAsText', 'tableWithoutOneName'] as const) {
        for (const [file, n] of Object.entries(found[rule])) {
          const was = baseline[rule]?.[file]
          if (!bare && (was === undefined || n > was))
            throw new Error(`${rule} ${file}: ${n}, more than the ${was ?? 0} allowed`)
        }
      }
      const sorted = (r: Record<string, number>) =>
        Object.fromEntries(Object.entries(r).sort(([a], [b]) => a.localeCompare(b)))
      writeFileSync(
        DEBT_FILE,
        `${JSON.stringify(
          {
            wholeValueAsText: sorted(found.wholeValueAsText),
            tableWithoutOneName: sorted(found.tableWithoutOneName),
          },
          null,
          2
        )}\n`
      )
    })
    return
  }

  for (const rule of ['wholeValueAsText', 'tableWithoutOneName'] as const) {
    it(`${rule}: no file goes above its count`, () => {
      const grown = Object.entries(found[rule])
        .filter(([file, n]) => n > (baseline[rule][file] ?? 0))
        .map(([file, n]) => `${file}: ${n} > ${baseline[rule][file] ?? 0}`)
      expect(
        grown,
        rule === 'wholeValueAsText'
          ? 'declare the kind of the value (status, date, datetime-recent, ...), not text'
          : "give the table one column of kind 'name' (or meta.primary)"
      ).toEqual([])
    })

    it(`${rule}: a file that went below its count lowers it (UPDATE_COLUMN_ROLE_DEBT=1)`, () => {
      const stale = Object.entries(baseline[rule])
        .filter(([file, n]) => (found[rule][file] ?? 0) < n)
        .map(([file, n]) => `${file}: ${found[rule][file] ?? 0} < ${n}`)
      expect(stale).toEqual([])
    })
  }
})
