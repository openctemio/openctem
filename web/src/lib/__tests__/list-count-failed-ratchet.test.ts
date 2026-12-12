/**
 * A list that failed to load has no count. `ListCount` has a `failed` state
 * ("Could not count"); a page that never passes it shows "0 assets" in the
 * header over "Couldn't load assets", which says the list is empty. Found on
 * the asset inventory under a rate limit.
 *
 * Every `<ListCount` passes `failed=`. The files that do not yet are a
 * baseline (`list-count-failed-debt.json`) that only goes down: a file not
 * listed may add none, and a listed file that was fixed must leave the list
 * (regenerate, the diff is reviewed):
 *   UPDATE_LIST_COUNT_DEBT=1 npx vitest run src/lib/__tests__/list-count-failed-ratchet.test.ts
 */
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'
import debt from './list-count-failed-debt.json'

const SRC = join(__dirname, '..', '..')
const DEBT_FILE = join(__dirname, 'list-count-failed-debt.json')
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries', 'node_modules'])
const UPDATE = process.env.UPDATE_LIST_COUNT_DEBT === '1'

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP_DIR.has(name) ? [] : sources(path)
    return name.endsWith('.tsx') && !/\.(test|spec|stories)\.tsx$/.test(name) ? [path] : []
  })
}

/** How many `<ListCount ... />` elements of a source pass no `failed`. */
export function countsWithoutFailed(source: string): number {
  return [...source.matchAll(/<ListCount\b[\s\S]*?\/>/g)].filter(
    (m) => !/\bfailed[=\s/]/.test(m[0])
  ).length
}

describe('a failed list does not show a count', () => {
  it('finds a count with no failed state', () => {
    expect(countsWithoutFailed('<ListCount total={n} loading={l} />')).toBe(1)
    expect(countsWithoutFailed('<ListCount\n  total={n}\n  failed={isError}\n/>')).toBe(0)
  })

  it('no list count without it outside the baseline, and the baseline only goes down', () => {
    const found = sources(SRC)
      .filter((file) => !file.endsWith(join('shared', 'components', 'list-title-row.tsx')))
      .filter((file) => countsWithoutFailed(readFileSync(file, 'utf8')) > 0)
      .map((file) => relative(SRC, file))
      .sort()
    if (UPDATE) {
      writeFileSync(DEBT_FILE, JSON.stringify(found, null, 2) + '\n')
      return
    }
    const baseline = debt as string[]
    expect(found.filter((file) => !baseline.includes(file))).toEqual([])
    expect(baseline.filter((file) => !found.includes(file))).toEqual([])
  })
})
