/**
 * State and criticality read the same on every page: a state is the shared
 * state pill (TonePill, ActivePill, StatusChip, HealthStatus), a criticality
 * is CriticalityBadge, a supporting fact is a SignalChip. A page that puts a
 * colour class on a kit Badge, or hand-styles a coloured pill out of a span,
 * draws its own look of the same meaning ("Active" green here, grey there).
 *
 * check-palette-drift.sh refuses such a Badge on one added line; this ratchet
 * also sees a Badge tag spread over several lines, a colour map passed as its
 * className, and a hand-styled state span, in both apps (web/src and
 * web/console/src):
 *
 * - a file that is not in state-chip-debt.json may hold none;
 * - a listed file may not go above its count;
 * - a listed file that went below its count must lower it, so the gain is
 *   kept (regenerate with UPDATE_STATE_CHIP_DEBT=1, see below).
 *
 * Escape hatch for a real exception: a `label-ok: <reason>` comment inside the
 * tag, as for check-palette-drift.sh.
 *
 *   UPDATE_STATE_CHIP_DEBT=1 npx vitest run src/lib/__tests__/state-chip-ratchet.test.ts
 */
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'
import debt from './state-chip-debt.json'

const WEB = join(__dirname, '..', '..', '..')
const ROOTS = [join(WEB, 'src'), join(WEB, 'console', 'src')]
const DEBT_FILE = join(__dirname, 'state-chip-debt.json')
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries'])
/** The label primitives themselves own their colours. */
const OWNERS = /^src\/components\/ui\//

const PALETTE =
  '(?:slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose)'
const SEMANTIC =
  '(?:primary|secondary|accent|destructive|warning|success|info|muted|foreground|background|card|signal|brand|sev-[a-z]+|st-[a-z]+-[a-z]+|hl-[a-z]+|prio-[0-9])'
/** A colour class on a Badge (hover: and other variants included). */
const BADGE_COLOUR = new RegExp(`\\b(?:bg|text|border|ring)-(?:${SEMANTIC}|${PALETTE}-\\d{2,3})\\b`)
/** A colour map handed to a Badge: SEVERITY_BADGE_SOFT[x], criticalityColors[x], statusClass[x]. */
const COLOUR_MAP =
  /\b(?:[A-Z][A-Z0-9_]*_(?:COLORS?|BADGE(?:_[A-Z]+)*|SOFT|LIGHT|CLASS)|\w+(?:Colors?|Class(?:es)?))\s*\[/
/** A state colour: the semantic states and the palette hues used for them. */
const STATE_COLOUR = new RegExp(
  `\\b(?:bg|text|border)-(?:success|warning|destructive|info|(?:green|emerald|red|rose|amber|yellow|orange)-\\d{2,3})\\b`
)

const BADGE_TAG = /<Badge\b(?:[^>"'{}]|"[^"]*"|'[^']*'|\{(?:[^{}]|\{[^{}]*\})*\})*>/g
const PILL_TAG = /<(?:span|div)\b(?:[^>"'{}]|"[^"]*"|'[^']*'|\{(?:[^{}]|\{[^{}]*\})*\})*>/g

/** Colour-classed Badges and hand-styled state pills in one file's text. */
export function countHandStates(text: string): number {
  let n = 0
  for (const [tag] of text.matchAll(BADGE_TAG)) {
    if (tag.includes('label-ok:')) continue
    if (BADGE_COLOUR.test(tag) || COLOUR_MAP.test(tag)) n++
  }
  for (const [tag] of text.matchAll(PILL_TAG)) {
    if (tag.includes('label-ok:')) continue
    if (/\brounded(?:-full|-md|-sm)?\b/.test(tag) && /\bpx-/.test(tag) && STATE_COLOUR.test(tag))
      n++
  }
  return n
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
      const key = relative(WEB, file)
      if (OWNERS.test(key)) continue
      const n = countHandStates(readFileSync(file, 'utf8'))
      if (n) out[key] = n
    }
  return out
}

const baseline = debt as Record<string, number>

describe('state chip ratchet', () => {
  it('reads a colour on a Badge and a hand-styled state pill', () => {
    expect(
      countHandStates('<Badge variant="outline" className="border-success/40 text-success">')
    ).toBe(1)
    expect(
      countHandStates(`<Badge
        variant="outline"
        className={cn('text-xs', on && 'border-success/30 bg-success/10 text-success')}
      >`)
    ).toBe(1)
    expect(countHandStates('<Badge variant="outline" className={criticalityColors[c]}>')).toBe(1)
    expect(countHandStates('<Badge className={cn("px-1", SEVERITY_BADGE_SOFT.high)}>')).toBe(0)
    expect(countHandStates('<Badge className={SEVERITY_BADGE_SOFT[s]}>')).toBe(1)
    expect(
      countHandStates('<span className="rounded-full bg-success/10 px-2 text-xs text-success">')
    ).toBe(1)
    expect(countHandStates('<Badge variant="outline">Active</Badge>')).toBe(0)
    expect(countHandStates('<span className="rounded-md border px-1.5 text-xs">')).toBe(0)
    expect(
      countHandStates('<Badge className="text-destructive" // label-ok: a path marker\n>')
    ).toBe(0)
  })

  const found = census()

  if (process.env.UPDATE_STATE_CHIP_DEBT === '1') {
    it('writes the baseline', () => {
      const sorted = Object.fromEntries(
        Object.entries(found).sort(([a], [b]) => a.localeCompare(b))
      )
      writeFileSync(DEBT_FILE, JSON.stringify(sorted, null, 2) + '\n')
    })
    return
  }

  it('adds no hand-styled state chip', () => {
    const grown = Object.entries(found)
      .filter(([file, n]) => n > (baseline[file] ?? 0))
      .map(([file, n]) => `${file}: ${n} (allowed ${baseline[file] ?? 0})`)
    expect(
      grown,
      'Draw a state with TonePill / ActivePill / StatusChip / HealthStatus, a criticality with CriticalityBadge and a supporting fact with SignalChip: no colour class on a Badge, no hand-styled pill'
    ).toEqual([])
  })

  it('keeps every gain (lower the baseline when a file shrinks)', () => {
    const stale = Object.entries(baseline)
      .filter(([file, n]) => (found[file] ?? 0) < n)
      .map(([file, n]) => `${file}: ${found[file] ?? 0} (baseline ${n})`)
    expect(stale, 'Run with UPDATE_STATE_CHIP_DEBT=1 and commit state-chip-debt.json').toEqual([])
  })
})
