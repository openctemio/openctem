/**
 * A column of kind `signals` or `tags` holds several chips, badges or pills.
 * Its cell is one of the shared fitting cells (ui-style-contract, "A chip is
 * never cut"): `ChipList` (whole chips that fit, then a "+N" that opens the
 * rest), `LabelChips`, `SurfaceFactsLine`, `RunHistory`, or a cell built on
 * them (`VulnChips`, `SignalsCell`, `ExploitSignals`, `ExposureThreatPills`).
 * A file that defines such a column without using any of them fails, unless
 * it is listed below with the reason its cell holds ONE value (nothing to
 * fold). A hand-made `flex-nowrap overflow-hidden` row of badges is how the
 * Exposures Signals column came to cut a chip in half at its edge.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'

const WEB = join(__dirname, '..', '..', '..', '..', '..', '..')
const ROOTS = [join(WEB, 'src'), join(WEB, 'console', 'src')].filter((d) => existsSync(d))
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries', 'node_modules'])

/**
 * The admin console's own tables, still on hand-made rows: its chip list is a
 * follow-up PR (the console has its own source root). Only shrinks.
 */
const CONSOLE_DEBT = new Set([
  'console/src/app/(console)/organizations/page.tsx',
  'console/src/app/(console)/security/administrators/page.tsx',
  'console/src/app/(console)/security/roles/page.tsx',
  'console/src/features/admin-console/components/shared-fleet-panels.tsx',
])

/** Files whose chip-kind columns each hold one value, with why. */
const ONE_VALUE: Record<string, string> = {
  'src/features/vulnerabilities/components/vulnerability-catalog-table.tsx':
    'KEV and Exploit are one badge or one word each',
}

const SHARED =
  /\b(ChipList|LabelChips|SurfaceFactsLine|RunHistory|VulnChips|SignalsCell|ExploitSignals|ExposureThreatPills)\b/

export const CHIP_KIND_RE = /\bkind:\s*['"](?:signals|tags)['"]/

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP_DIR.has(name) ? [] : sources(path)
    if (/\.(test|spec|stories)\.tsx?$/.test(name) || name.endsWith('.d.ts')) return []
    return /\.tsx$/.test(name) ? [path] : []
  })
}

/** Does a file define a chip-kind column without a shared fitting cell? */
export function bypassesChipList(text: string): boolean {
  return CHIP_KIND_RE.test(text) && !SHARED.test(text)
}

describe('chip list ratchet', () => {
  it('flags a chip column with a hand-made badge row', () => {
    const bad = `{ id: 's', meta: { kind: 'signals' }, cell: () => <div className="flex-nowrap overflow-hidden"><Badge/></div> }`
    expect(bypassesChipList(bad)).toBe(true)
    expect(bypassesChipList(bad + ' <ChipList items={[]} label="x" />')).toBe(false)
    expect(bypassesChipList(`{ meta: { kind: 'name' } }`)).toBe(false)
  })

  it('every chip-kind column uses the shared chip list', () => {
    const offenders: string[] = []
    for (const root of ROOTS)
      for (const file of sources(root)) {
        const rel = relative(WEB, file)
        if (rel in ONE_VALUE || CONSOLE_DEBT.has(rel)) continue
        if (bypassesChipList(readFileSync(file, 'utf8'))) offenders.push(rel)
      }
    expect(offenders).toEqual([])
  })

  it('lists no file that is gone', () => {
    for (const rel of [...Object.keys(ONE_VALUE), ...CONSOLE_DEBT])
      expect(existsSync(join(WEB, rel))).toBe(true)
  })
})
