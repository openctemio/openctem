/**
 * Lists built by hand (a framed `divide-y` box) do not get the list surface
 * from the data table. They move to it (`bg-card`, or `DataTable`) when their
 * page is changed; until then each file is counted here, and a count may only
 * go down.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'
import debt from './list-surface-debt.json'

const WEB = join(__dirname, '..', '..', '..')
const ROOTS = [join(WEB, 'src'), join(WEB, 'console', 'src')].filter((d) => existsSync(d))
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'node_modules'])

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP_DIR.has(name) ? [] : sources(path)
    return /\.tsx$/.test(name) && !/\.(test|spec|stories)\.tsx$/.test(name) ? [path] : []
  })
}

/** Lines that frame a divided list without giving it the card surface. */
export function unsurfacedLists(text: string): number {
  return text
    .split('\n')
    .filter(
      (line) =>
        /\bdivide-y\b/.test(line) &&
        /(?:^|[\s"'`])border(?=$|[\s"'`])/.test(line) &&
        !/\bbg-card\b/.test(line)
    ).length
}

const found = Object.fromEntries(
  ROOTS.flatMap(sources)
    .map((file) => [relative(WEB, file), unsurfacedLists(readFileSync(file, 'utf8'))] as const)
    .filter(([, n]) => n > 0)
    .sort(([a], [b]) => a.localeCompare(b))
)

describe('hand-built list debt', () => {
  it('counts a framed list with no surface', () => {
    expect(unsurfacedLists('<ul className="divide-y rounded-md border">')).toBe(1)
    expect(unsurfacedLists('<ul className="divide-y rounded-lg border bg-card">')).toBe(0)
    expect(unsurfacedLists('<ul className="divide-y">')).toBe(0)
    expect(unsurfacedLists('<ul className="divide-y border-t">')).toBe(0)
  })

  it('only goes down', () => {
    // Equal, not "at most": a list that moves takes its count with it.
    expect(found).toEqual(debt)
  })
})
