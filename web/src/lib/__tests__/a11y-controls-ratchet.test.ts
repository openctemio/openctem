/**
 * Two keyboard and screen-reader defects that show in the source
 * (web/docs/ui-style-contract.md, "Keyboard and screen readers"); the scan is
 * `web/scripts/a11y-controls.mjs`, over the tenant app and the console.
 *
 * - An icon-only button with no accessible name: a screen reader says
 *   "button" and nothing else. A tooltip is not a name. Use `IconButton`
 *   (`label` is required and is both the name and the tooltip) or give the
 *   button an `aria-label`. Baseline: `icon-button-name-debt.json`.
 * - An element that is not a control (a div, a table row, a card) with
 *   `onClick` and no key handler: a mouse can use it, a keyboard cannot.
 *   Use a button or a link, or the shared DataTable's `onRowClick` (rows and
 *   phone cards are tab stops, Enter and Space open them), or give the
 *   element a role, `tabIndex` and a key handler. A row or card whose name is
 *   a `RowNameLink` is fine: the link is its keyboard way to the same detail.
 *   Baseline: `click-only-debt.json`.
 *
 * Both baselines only go down: a file not listed may add none, a listed file
 * may not go above its count, and a file that went below must lower it
 * (regenerate with UPDATE_A11Y_DEBT=1, the diff is reviewed):
 *   UPDATE_A11Y_DEBT=1 npx vitest run src/lib/__tests__/a11y-controls-ratchet.test.ts
 * A real exception carries `a11y-ok: <reason>` on the element's line or the
 * line above it.
 */
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { findClickOnlyElements, findUnnamedIconButtons } from '../../../scripts/a11y-controls.mjs'

const WEB = join(__dirname, '..', '..', '..')
const UPDATE = process.env.UPDATE_A11Y_DEBT === '1'

type Found = Map<string, number[]>

function ratchet(name: string, debtFile: string, find: (web: string) => Found) {
  it(`${name}: no file above its baseline, and the baseline only goes down`, () => {
    const path = join(__dirname, debtFile)
    const found = find(WEB)
    const counts = Object.fromEntries(
      [...found.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([f, l]) => [f, l.length])
    )
    if (UPDATE) {
      writeFileSync(path, JSON.stringify(counts, null, 2) + '\n')
      return
    }
    const debt = JSON.parse(readFileSync(path, 'utf8')) as Record<string, number>
    const over = [...found.entries()]
      .filter(([f, lines]) => lines.length > (debt[f] ?? 0))
      .map(([f, lines]) => `${f}:${lines.join(',')} (baseline ${debt[f] ?? 0})`)
    expect(over, `${name}; fix them (see the comment at the top of this test)`).toEqual([])
    const lower = Object.entries(debt)
      .filter(([f, n]) => (counts[f] ?? 0) < n)
      .map(([f, n]) => `${f}: ${counts[f] ?? 0} < ${n}`)
    expect(lower, 'fixed: lower the baseline with UPDATE_A11Y_DEBT=1').toEqual([])
  }, 120_000)
}

describe('keyboard and screen-reader controls', () => {
  ratchet('icon-only buttons without a name', 'icon-button-name-debt.json', findUnnamedIconButtons)
  ratchet('click-only elements', 'click-only-debt.json', findClickOnlyElements)
})
