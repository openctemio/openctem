/**
 * Decoration on page content (contract section 10, R11 and
 * R12: Sparkles for AI only, no gradients, no heavy shadow or large radius on page
 * content, no uppercase labels, no ping or bounce, no icon in a
 * tinted circle, no emoji). scripts/decoration.mjs counts them per file and rule.
 *
 * Today's count is the baseline (scripts/decoration-debt.json); it may only go down:
 * - a file or rule that is not listed may add none;
 * - a listed file may not go above its count;
 * - a file that went below its count prints a hint to lower it; it does not fail,
 *   so a clean-up that lands before another one cannot break it in the merge queue.
 * A real exception says why on its line: `decoration-ok: <reason>`.
 * Regenerate after a clean-up (the diff is reviewed):
 *   UPDATE_DECORATION_DEBT=1 npx vitest run src/lib/__tests__/decoration-ratchet.test.ts
 */
import { writeFileSync } from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { findDecoration } from '../../../scripts/decoration.mjs'
import debt from '../../../scripts/decoration-debt.json'

const WEB = path.resolve(__dirname, '../../..')
const DEBT_FILE = path.join(WEB, 'scripts/decoration-debt.json')
const baseline = debt as Record<string, Record<string, number>>
const found = findDecoration(WEB) as Record<string, Record<string, number>>

function sorted(o: Record<string, Record<string, number>>) {
  return Object.fromEntries(
    Object.keys(o)
      .sort()
      .map((f) => [
        f,
        Object.fromEntries(Object.entries(o[f]).sort(([a], [b]) => (a < b ? -1 : 1))),
      ])
  )
}

describe('page code carries no gradient, heavy shadow, large radius or other decoration', () => {
  if (process.env.UPDATE_DECORATION_DEBT === '1') {
    it('writes the baseline', () => {
      writeFileSync(DEBT_FILE, JSON.stringify(sorted(found), null, 2) + '\n')
    })
    return
  }

  const cells = (o: Record<string, Record<string, number>>) =>
    Object.entries(o).flatMap(([f, rules]) =>
      Object.entries(rules).map(([r, n]) => [f, r, n] as const)
    )

  it('adds no decoration', () => {
    const grown = cells(found)
      .filter(([f, r, n]) => n > (baseline[f]?.[r] ?? 0))
      .map(([f, r, n]) => `${f} ${r}: ${n} (allowed ${baseline[f]?.[r] ?? 0})`)
    expect(
      grown,
      'New decoration (contract section 10, R11 and R12). Use the kit, or add `decoration-ok: <reason>` on the line:\n' +
        grown.join('\n')
    ).toEqual([])
  })

  it('hints to lower the baseline when a clean-up removes some', () => {
    const shrunk = cells(baseline)
      .filter(([f, r, n]) => (found[f]?.[r] ?? 0) < n)
      .map(([f, r, n]) => `${f} ${r}: ${found[f]?.[r] ?? 0} (recorded ${n})`)
    if (shrunk.length > 0)
      console.info(
        'Decoration went down; lower scripts/decoration-debt.json: UPDATE_DECORATION_DEBT=1 npx vitest run src/lib/__tests__/decoration-ratchet.test.ts\n' +
          shrunk.join('\n')
      )
    expect(shrunk.length).toBeGreaterThanOrEqual(0)
  })
})
