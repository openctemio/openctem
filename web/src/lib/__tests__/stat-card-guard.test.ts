/**
 * Guard: a page's key figures use the shared `MetricStrip`
 * (features/shared/components/metric-strip.tsx).
 *
 * A figure drawn by hand as a card with a big `CardTitle` number is where the
 * repository page grew its own five-card grid: values on different lines
 * (the risk score sat 28 px under the counts), a red card frame for one tile,
 * an English label outside the catalogs and no link to the list a number
 * counts (2026-12-03). The strip keeps one baseline, one tone rule (red only
 * for a positive problem count) and makes each number open its list.
 *
 * The file listed below predates this guard (one pass-rate card per
 * framework); take it off the list when it moves to the strip, never add one.
 */
import fs from 'node:fs'
import path from 'node:path'

import { describe, expect, it } from 'vitest'

const SRC_ROOT = path.resolve(__dirname, '../..')

const NOT_YET_MIGRATED = new Set(['app/(dashboard)/(validation)/control-testing/page.tsx'])

function tsxFiles(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = path.join(dir, e.name)
    if (e.isDirectory())
      return e.name === 'node_modules' || e.name === '__tests__' ? [] : tsxFiles(p)
    return e.name.endsWith('.tsx') && !e.name.includes('.test.') ? [p] : []
  })
}

/** A `CardTitle` whose class list (a string or a `cn(...)` call) sets a figure size. */
const BIG_NUMBER_TITLE = /<CardTitle\b[^>]*\btext-(2xl|3xl|4xl|figure|figure-lead)\b/

describe('key figures', () => {
  const drawsBigNumber = (rel: string) =>
    BIG_NUMBER_TITLE.test(fs.readFileSync(path.join(SRC_ROOT, rel), 'utf8'))
  const files = tsxFiles(SRC_ROOT).map((f) => path.relative(SRC_ROOT, f).split(path.sep).join('/'))

  it('are drawn by the shared metric strip, not as big-number cards', () => {
    const offenders = files.filter((rel) => !NOT_YET_MIGRATED.has(rel)).filter(drawsBigNumber)
    expect(offenders).toEqual([])
  })

  it('lists only files that still need migrating', () => {
    const stale = [...NOT_YET_MIGRATED].filter(
      (rel) => !files.includes(rel) || !drawsBigNumber(rel)
    )
    expect(stale).toEqual([])
  })

  it('recognises a big-number card title', () => {
    expect(BIG_NUMBER_TITLE.test(`<CardTitle className={cn('text-3xl', tone)}>`)).toBe(true)
    expect(BIG_NUMBER_TITLE.test(`<CardTitle className="flex items-center gap-2 text-base">`)).toBe(
      false
    )
  })
})
