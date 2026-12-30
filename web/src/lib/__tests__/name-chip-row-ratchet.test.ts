/**
 * A row's name keeps its width: chips or a hint after a name go through the
 * shared `NameAndChips`, which moves them under a name too long to share its
 * line. A row built by hand as one line that does not wrap (a name that ends
 * in an ellipsis, then a chip that never shrinks) cuts the name to a few
 * letters on a phone while the chip stays whole ("Seedfull bounty..." beside
 * "accept the terms to open").
 *
 * The census reads every .tsx file of both apps (web/src, web/console/src)
 * for such a row: a flex row that does not wrap, holding, as direct children,
 * a name (a `truncate` box, a `RowNameLink`, or a `min-w-0 flex-1` box with a
 * `truncate` inside) followed by a chip (a kit chip, or a `shrink-0` element
 * with text or a chip inside).
 *
 * - a file that is not in name-chip-row-debt.json may hold none;
 * - a listed file may not go above its count;
 * - a listed file that went below its count must lower it, so the gain is
 *   kept (regenerate with UPDATE_NAME_CHIP_ROW_DEBT=1, see below).
 *
 * Escape hatch for a real exception (a fixed-width control strip, a row that
 * is meant to cut the name): a `name-row-ok: <reason>` comment inside the row's
 * opening tag.
 *
 *   UPDATE_NAME_CHIP_ROW_DEBT=1 npx vitest run src/lib/__tests__/name-chip-row-ratchet.test.ts
 */
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'
import debt from './name-chip-row-debt.json'

const WEB = join(__dirname, '..', '..', '..')
const ROOTS = [join(WEB, 'src'), join(WEB, 'console', 'src')]
const DEBT_FILE = join(__dirname, 'name-chip-row-debt.json')
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries'])

/** Kit chips: always whole, so a name beside them is what gives way. */
const CHIPS = new Set([
  'Badge',
  'Tag',
  'StatusChip',
  'StatusLozenge',
  'TonePill',
  'ActivePill',
  'SignalChip',
  'KevBadge',
  'PriorityBadge',
  'SeverityBadge',
  'CriticalityBadge',
  'HealthStatus',
])
/** Components that draw a row's name with its own ellipsis. */
const NAMES = new Set(['RowNameLink'])

/** An opening tag (attributes with quoted strings and braces two deep), or a closing one. */
const TAG =
  /<(\/?)([A-Za-z][\w.]*)?((?:[^>"'{}]|"[^"]*"|'[^']*'|\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*\})*)>/g

interface Node {
  name: string
  attrs: string
  children: Node[]
  /** A `truncate` anywhere in the subtree (itself included). */
  truncates: boolean
  /** A kit chip anywhere below. */
  chip: boolean
  /** Text (a literal or an expression) anywhere below. */
  text: boolean
}

const has = (attrs: string, cls: string) =>
  new RegExp(`(?:^|[\\s"'\`])${cls.replace(/[-[\]/]/g, '\\$&')}(?=[\\s"'\`]|$)`).test(attrs)

const isRow = (n: Node) =>
  has(n.attrs, 'flex') &&
  !has(n.attrs, 'flex-wrap') &&
  !has(n.attrs, 'flex-col') &&
  !n.attrs.includes('name-row-ok:')

const isName = (n: Node) =>
  NAMES.has(n.name) ||
  has(n.attrs, 'truncate') ||
  (has(n.attrs, 'min-w-0') && has(n.attrs, 'flex-1') && n.truncates)

const isChip = (n: Node) =>
  CHIPS.has(n.name) || (/^[a-z]/.test(n.name) && has(n.attrs, 'shrink-0') && (n.text || n.chip))

/** Hand-built name rows (a name, then a whole chip on one line) in one file's text. */
export function countNameChipRows(text: string): number {
  const root: Node = {
    name: '#root',
    attrs: '',
    children: [],
    truncates: false,
    chip: false,
    text: false,
  }
  const stack: Node[] = [root]
  let count = 0
  let last = 0
  const close = (n: Node) => {
    const parent = stack[stack.length - 1]
    if (isRow(n)) {
      const at = n.children.findIndex(isName)
      if (at >= 0 && n.children.slice(at + 1).some(isChip)) count++
    }
    parent.children.push(n)
    parent.truncates ||= n.truncates
    parent.chip ||= n.chip || CHIPS.has(n.name)
    parent.text ||= n.text
  }
  for (const m of text.matchAll(TAG)) {
    const at = m.index ?? 0
    const before = text[at - 1] ?? ''
    // A type argument (useState<string>, Array<T>), not an element.
    if (/[\w.$\])]/.test(before)) continue
    const [, slash, name = '', attrs] = m
    // A comparison (a < b && c > d), not a fragment.
    if (!name && attrs.trim() !== '') continue
    const top = stack[stack.length - 1]
    if (text.slice(last, at).replace(/[\s(){}]|&&|\?|:/g, '').length > 0) top.text = true
    last = at + m[0].length
    if (slash) {
      // Close up to the matching element (an unmatched close is ignored).
      const i = stack.map((n) => n.name).lastIndexOf(name)
      if (i <= 0) continue
      while (stack.length > i) close(stack.pop() as Node)
      continue
    }
    const node: Node = {
      name,
      attrs,
      children: [],
      truncates: has(attrs, 'truncate') || NAMES.has(name),
      chip: false,
      text: false,
    }
    if (attrs.trimEnd().endsWith('/')) {
      stack.push(node)
      close(stack.pop() as Node)
    } else stack.push(node)
  }
  while (stack.length > 1) close(stack.pop() as Node)
  return count
}

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP_DIR.has(name) ? [] : sources(path)
    if (/\.(test|spec|stories)\.tsx?$/.test(name)) return []
    return name.endsWith('.tsx') ? [path] : []
  })
}

function census(): Record<string, number> {
  const out: Record<string, number> = {}
  for (const root of ROOTS)
    for (const file of sources(root)) {
      const n = countNameChipRows(readFileSync(file, 'utf8'))
      if (n) out[relative(WEB, file)] = n
    }
  return out
}

const baseline = debt as Record<string, number>

describe('name and chip row ratchet', () => {
  it('reads a hand-built name row and leaves the shared one alone', () => {
    // The programs name cell before NameAndChips.
    expect(
      countNameChipRows(`<span className="flex min-w-0 items-center gap-1.5">
        {p.visibility === 'private' && <Lock className="h-3.5 w-3.5 shrink-0" />}
        <Link href={href} className="truncate font-medium">{p.name}</Link>
        {p.locked && (
          <span className="text-muted-foreground shrink-0 text-xs">{t('x', 'accept')}</span>
        )}
      </span>`)
    ).toBe(1)
    // The threat model row before NameAndChips.
    expect(
      countNameChipRows(`<button className="flex w-full items-center gap-4">
        <div className="min-w-0 flex-1"><p className="truncate font-medium">{m.name}</p></div>
        <div className="flex shrink-0 flex-col items-end gap-2 sm:flex-row">
          <Badge variant="secondary">{n}</Badge>
        </div>
      </button>`)
    ).toBe(1)
    // A kit chip straight after the name.
    expect(
      countNameChipRows(
        '<div className="flex items-center gap-2"><span className="truncate">{a}</span><Badge>{b}</Badge></div>'
      )
    ).toBe(1)
    // A wrapping row, an icon after the name, a chip before the name.
    expect(
      countNameChipRows(
        '<div className="flex flex-wrap gap-2"><span className="truncate">{a}</span><Badge>{b}</Badge></div>'
      )
    ).toBe(0)
    expect(
      countNameChipRows(
        '<div className="flex items-center"><span className="truncate">{a}</span><ChevronRight className="shrink-0" /></div>'
      )
    ).toBe(0)
    expect(
      countNameChipRows(
        '<div className="flex items-center"><Badge>{b}</Badge><span className="truncate">{a}</span></div>'
      )
    ).toBe(0)
    // The shared row, and the escape hatch.
    expect(
      countNameChipRows(
        '<NameAndChips name={<span className="truncate">{a}</span>} chips={<Badge>{b}</Badge>} />'
      )
    ).toBe(0)
    expect(
      countNameChipRows(
        '<div className="flex" data-x={/* name-row-ok: fixed strip */ 1}><span className="truncate">{a}</span><Badge>{b}</Badge></div>'
      )
    ).toBe(0)
    // A type argument is not an element.
    expect(countNameChipRows('const x = useMemo<ColumnDef<Row>[]>(() => [], [])')).toBe(0)
  })

  const found = census()

  if (process.env.UPDATE_NAME_CHIP_ROW_DEBT === '1') {
    it('writes the baseline', () => {
      const sorted = Object.fromEntries(
        Object.entries(found).sort(([a], [b]) => a.localeCompare(b))
      )
      writeFileSync(DEBT_FILE, JSON.stringify(sorted, null, 2) + '\n')
    })
    return
  }

  it('adds no hand-built name and chip row', () => {
    const grown = Object.entries(found)
      .filter(([file, n]) => n > (baseline[file] ?? 0))
      .map(([file, n]) => `${file}: ${n} (allowed ${baseline[file] ?? 0})`)
    expect(
      grown,
      'Put chips or a hint after a name with NameAndChips (features/shared): they move under a long name instead of cutting it'
    ).toEqual([])
  })

  it('keeps every gain (lower the baseline when a file shrinks)', () => {
    const stale = Object.entries(baseline)
      .filter(([file, n]) => (found[file] ?? 0) < n)
      .map(([file, n]) => `${file}: ${found[file] ?? 0} (baseline ${n})`)
    expect(
      stale,
      'Run with UPDATE_NAME_CHIP_ROW_DEBT=1 and commit name-chip-row-debt.json'
    ).toEqual([])
  })
})
