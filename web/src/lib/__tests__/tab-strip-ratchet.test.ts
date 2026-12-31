/**
 * One tab strip (`web/docs/ui-style-contract.md`, "Tabs"; `.claude/rules/ui.md`,
 * "Navigation and phone"): every row of tabs, in-page `Tabs`, route
 * `SectionTabs`, sheet `DetailTabs`, wizard steps and section jump rows, is the
 * shared strip (`TAB_STRIP_CLASS` + `useTabStripScroll`) inside its
 * `TabStripFrame`. It is one swipe row on a phone (snap, edge fade, active tab
 * in view) and shows a scroll button at a cut edge on a mouse, the button
 * beside the strip so it never covers a tab. The 2026-12-07 review found two
 * looks for one pattern: route tabs with an edge fade only (cut labels on a
 * desktop with no way to scroll), in-page tabs with buttons, a second
 * scroller wrapped around a `TabsList`, sheet tabs folded into a "More" menu
 * and rows that rolled their own strip.
 *
 * Rules, over both apps (`web/src`, and `web/console/src` keyed
 * `console/src/...`):
 * 1. A file that uses the strip's parts (`TAB_STRIP_CLASS`,
 *    `useTabStripScroll`, `EDGE_FADE_X_CLASS`) outside the kit also renders
 *    `TabStripFrame`: no strip without its frame.
 * 2. No tabs fold into a menu (`data-slot="tabs-more"`).
 * 3. No second scroller: a `TabsList` gets no `overflow-x-auto` of its own and
 *    no `overflow-x-auto` box wrapped right around it.
 * 4. Hand-rolled tabs (`role="tab"` / `role="tablist"` outside the kit) are a
 *    ratchet: a file not in the baseline may add none, a listed file may not go
 *    above its count, and a file that went below must lower it (regenerate with
 *    UPDATE_TAB_STRIP_DEBT=1, the diff is reviewed):
 *    UPDATE_TAB_STRIP_DEBT=1 npx vitest run src/lib/__tests__/tab-strip-ratchet.test.ts
 */
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'
import debt from './tab-strip-debt.json'

const SRC = join(__dirname, '..', '..')
const WEB = join(SRC, '..')
const CONSOLE_SRC = join(WEB, 'console', 'src')
const DEBT_FILE = join(__dirname, 'tab-strip-debt.json')
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries', 'node_modules'])

/** The kit: the strip, its frame and the tabs primitive. */
const KIT = new Set(['components/ui/tab-strip.tsx', 'components/ui/tabs.tsx'])

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP_DIR.has(name) ? [] : sources(path)
    if (/\.(test|spec|stories)\.tsx?$/.test(name) || name.endsWith('.d.ts')) return []
    return /\.tsx?$/.test(name) ? [path] : []
  })
}

function key(file: string): string {
  return file.startsWith(CONSOLE_SRC) ? relative(WEB, file) : relative(SRC, file)
}

function files(): Array<[string, string]> {
  const out: Array<[string, string]> = []
  for (const root of [SRC, CONSOLE_SRC].filter((d) => existsSync(d)))
    for (const file of sources(root)) {
      if (root === SRC && file.startsWith(CONSOLE_SRC)) continue
      out.push([key(file), readFileSync(file, 'utf8')])
    }
  return out
}

/** Rule 1: the strip's parts are used without its frame. */
export function stripWithoutFrame(source: string): boolean {
  const parts = /\b(TAB_STRIP_CLASS|useTabStripScroll|EDGE_FADE_X_CLASS)\b/.test(source)
  return parts && !/<TabStripFrame\b/.test(source)
}

/** Rule 2: tabs folded into a menu. */
export function foldsTabs(source: string): boolean {
  return /data-slot=["']tabs-more["']/.test(source)
}

/** Rule 3: lines (1-based) where a `TabsList` gets a second scroller. */
export function secondScrollers(source: string): number[] {
  const out: number[] = []
  const lineOf = (i: number) => source.slice(0, i).split('\n').length
  for (const m of source.matchAll(/<TabsList\b[^>]*\boverflow-x-auto\b[^>]*>/g))
    out.push(lineOf(m.index ?? 0))
  for (const m of source.matchAll(/<div\b[^>]*\boverflow-x-auto\b[^>]*>\s*<TabsList\b/g))
    out.push(lineOf(m.index ?? 0))
  return out
}

/** Rule 4: hand-rolled tab roles. */
export function handRolledTabs(source: string): number {
  // A JSX attribute, not a CSS selector string ('[role="tab"]').
  return source.match(/(?<![[\w-])role=(?:["']|\{\s*["'])tab(?:list)?["']/g)?.length ?? 0
}

describe('tab strip finders', () => {
  it('finds a strip used without its frame, and passes one inside it', () => {
    expect(
      stripWithoutFrame(`useTabStripScroll(ref)
<nav ref={ref} className={cn('flex overflow-x-auto', EDGE_FADE_X_CLASS)}>`)
    ).toBe(true)
    expect(
      stripWithoutFrame(
        `<TabStripFrame><ol ref={ref} className={TAB_STRIP_CLASS}></ol></TabStripFrame>`
      )
    ).toBe(false)
    expect(stripWithoutFrame(`<Tabs><TabsList /></Tabs>`)).toBe(false)
  })

  it('finds tabs folded into a More menu', () => {
    expect(foldsTabs(`<button className={TAB_CLASS} data-slot="tabs-more">`)).toBe(true)
    expect(foldsTabs(`<TabsList>`)).toBe(false)
  })

  it('finds a second scroller on or around a TabsList', () => {
    expect(
      secondScrollers(`<TabsList className="no-scrollbar max-w-full overflow-x-auto">`)
    ).toEqual([1])
    expect(
      secondScrollers(`<Tabs>
  <div className="-mx-1 overflow-x-auto px-1">
    <TabsList>`)
    ).toEqual([2])
    expect(secondScrollers(`<TabsList className="mb-4">`)).toEqual([])
  })

  it('counts hand-rolled tab roles', () => {
    expect(
      handRolledTabs(`<div role="tablist"><button role="tab" /><button role={'tab'} /></div>`)
    ).toBe(3)
    expect(handRolledTabs(`<div role="tabpanel">`)).toBe(0)
    expect(handRolledTabs(`const OPENER = 'button,[role="tab"],summary'`)).toBe(0)
  })
})

describe('one tab strip', () => {
  const all = files().filter(([name]) => !KIT.has(name))

  it('renders every strip inside its TabStripFrame', () => {
    expect(all.filter(([, s]) => stripWithoutFrame(s)).map(([n]) => n)).toEqual([])
  })

  it('never folds tabs into a menu', () => {
    expect(all.filter(([, s]) => foldsTabs(s)).map(([n]) => n)).toEqual([])
  })

  it('gives a TabsList no second scroller', () => {
    const hits = all.flatMap(([n, s]) => secondScrollers(s).map((line) => `${n}:${line}`))
    expect(hits).toEqual([])
  })

  it('does not grow the hand-rolled tabs (shrink-only baseline)', () => {
    const census: Record<string, number> = {}
    for (const [n, s] of all) {
      const count = handRolledTabs(s)
      if (count) census[n] = count
    }
    if (process.env.UPDATE_TAB_STRIP_DEBT) {
      const sorted = Object.fromEntries(
        Object.entries(census).sort(([a], [b]) => a.localeCompare(b))
      )
      writeFileSync(DEBT_FILE, `${JSON.stringify(sorted, null, 2)}\n`)
      return
    }
    const baseline = debt as Record<string, number>
    const grown = Object.entries(census)
      .filter(([n, c]) => c > (baseline[n] ?? 0))
      .map(([n, c]) => `${n}: ${c} (baseline ${baseline[n] ?? 0}); use Tabs or SectionTabs`)
    const shrunk = Object.entries(baseline)
      .filter(([n, c]) => (census[n] ?? 0) < c)
      .map(([n, c]) => `${n}: ${census[n] ?? 0} (baseline ${c}); lower the baseline`)
    expect(grown).toEqual([])
    expect(shrunk).toEqual([])
  })
})
