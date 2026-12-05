/**
 * A table cell with nothing to show draws the shared `EmptyCell` (a muted
 * "—" with the "Not collected" title), never a hand-typed "-", "–", "—" or
 * blank span: one empty value everywhere (ui-style-contract, "Unknown
 * facts"). A hand-typed "—" looks like the kit's but has no hover text, its
 * own size and no `data-slot`, so the layout checks cannot tell it from a
 * value. A file that defines table columns (`ColumnDef`) may not contain a
 * span whose only content is a dash.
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

/** A span (or any inline element) holding only a hyphen, en dash or em dash. */
export const DASH_SPAN = /<(?:span|p)\b[^>]*>\s*[-–—]\s*<\/(?:span|p)>/

/**
 * Table files that still type their own "—", left to the reviews of their
 * areas. The list only shrinks: fix a file and remove it here; a new file is
 * never added.
 */
const EM_DASH_DEBT = new Set([
  'src/app/(dashboard)/(discovery)/assets/changes/page.tsx',
  'src/app/(dashboard)/(discovery)/credentials/page.tsx',
  'src/app/(dashboard)/(discovery)/scans/workflows/page.tsx',
  'src/app/(dashboard)/(mobilization)/sla/page.tsx',
  'src/app/(dashboard)/(scoping)/attack-surface/external/page.tsx',
  'src/app/(dashboard)/(scoping)/crown-jewels/page.tsx',
  'src/features/assets/components/inventory/inventory-table.tsx',
  'src/features/pentest/components/pentest-findings-section.tsx',
  'src/features/sensors/components/sensor-table.tsx',
  'src/features/vulnerabilities/components/vulnerability-catalog-table.tsx',
])

export function hasHandTypedEmpty(text: string): boolean {
  return /\bColumnDef\b/.test(text) && DASH_SPAN.test(text)
}

describe('empty cell ratchet', () => {
  it('flags a hand-typed dash', () => {
    const cols = 'const c: ColumnDef<R>[] = []'
    expect(hasHandTypedEmpty(`${cols}\n<span className="text-muted-foreground">-</span>`)).toBe(
      true
    )
    expect(hasHandTypedEmpty(`${cols}\n<span className="text-xs">—</span>`)).toBe(true)
    expect(hasHandTypedEmpty(`${cols}\n<EmptyCell />`)).toBe(false)
    expect(hasHandTypedEmpty('<span>-</span>')).toBe(false)
  })

  it('no table file draws its own empty value', () => {
    const offenders: string[] = []
    for (const root of ROOTS)
      for (const file of sources(root))
        if (hasHandTypedEmpty(readFileSync(file, 'utf8')) && !EM_DASH_DEBT.has(relative(WEB, file)))
          offenders.push(relative(WEB, file))
    expect(offenders).toEqual([])
  })

  it('the debt list only names files that still type their own dash', () => {
    const fixed = [...EM_DASH_DEBT].filter((rel) => {
      const path = join(WEB, rel)
      return !existsSync(path) || !hasHandTypedEmpty(readFileSync(path, 'utf8'))
    })
    expect(fixed, 'remove these from EM_DASH_DEBT').toEqual([])
  })
})
