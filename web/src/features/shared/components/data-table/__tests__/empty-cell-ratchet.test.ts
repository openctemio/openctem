/**
 * A table cell with nothing to show draws the shared `EmptyCell` (a muted
 * "—" with the "Not collected" title), never a hand-typed "-", "–" or blank
 * span: one empty value everywhere (ui-style-contract, "Unknown facts"). A
 * file that defines table columns (`ColumnDef`) may not contain a span whose
 * only content is a dash.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'

const WEB = join(__dirname, '..', '..', '..', '..', '..', '..')
const ROOTS = [join(WEB, 'src'), join(WEB, 'console', 'src')].filter((d) => existsSync(d))
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries', 'node_modules'])

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP_DIR.has(name) ? [] : sources(path)
    return /\.tsx$/.test(name) && !/\.(test|spec|stories)\.tsx$/.test(name) ? [path] : []
  })
}

/** A span (or any inline element) holding only a hyphen or en dash. */
export const DASH_SPAN = /<(?:span|p)\b[^>]*>\s*[-–]\s*<\/(?:span|p)>/

export function hasHandTypedEmpty(text: string): boolean {
  return /\bColumnDef\b/.test(text) && DASH_SPAN.test(text)
}

describe('empty cell ratchet', () => {
  it('flags a hand-typed dash', () => {
    const cols = 'const c: ColumnDef<R>[] = []'
    expect(hasHandTypedEmpty(`${cols}\n<span className="text-muted-foreground">-</span>`)).toBe(
      true
    )
    expect(hasHandTypedEmpty(`${cols}\n<EmptyCell />`)).toBe(false)
    expect(hasHandTypedEmpty('<span>-</span>')).toBe(false)
  })

  it('no table file draws its own empty value', () => {
    const offenders: string[] = []
    for (const root of ROOTS)
      for (const file of sources(root))
        if (hasHandTypedEmpty(readFileSync(file, 'utf8'))) offenders.push(relative(WEB, file))
    expect(offenders).toEqual([])
  })
})
