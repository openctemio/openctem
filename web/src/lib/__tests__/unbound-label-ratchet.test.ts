/**
 * A `<Label>` with no `htmlFor` names nothing: the field under it has a
 * visible label and no accessible name, and a click on the words does not
 * focus the field. Found on the compliance "Update control status" dialog
 * and the team "Assign asset" dialog. Write `<Label htmlFor="id">` with the
 * same `id` on the control (the select trigger for a Select).
 *
 * The baseline (`unbound-label-debt.json`) only goes down: a file not listed
 * may add none, a listed file may not go above its count, and a file that
 * went below must lower it (regenerate, the diff is reviewed):
 *   UPDATE_UNBOUND_LABEL_DEBT=1 npx vitest run src/lib/__tests__/unbound-label-ratchet.test.ts
 * A label that is the heading of a group of controls and not of one field
 * carries `label-group-ok: <reason>` on its line.
 */
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'
import debt from './unbound-label-debt.json'

const SRC = join(__dirname, '..', '..')
const DEBT_FILE = join(__dirname, 'unbound-label-debt.json')
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries', 'node_modules'])
const UPDATE = process.env.UPDATE_UNBOUND_LABEL_DEBT === '1'

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP_DIR.has(name) ? [] : sources(path)
    return name.endsWith('.tsx') && !/\.(test|spec|stories)\.tsx$/.test(name) ? [path] : []
  })
}

/** How many `<Label>` tags with no attribute at all a source has. */
export function countUnboundLabels(source: string): number {
  return source
    .split('\n')
    .filter((line) => /<Label>/.test(line) && !line.includes('label-group-ok:')).length
}

describe('labels tied to their fields', () => {
  it('counts a bare label and not a bound or excused one', () => {
    expect(countUnboundLabels('<Label>Owner</Label>\n<Input />')).toBe(1)
    expect(countUnboundLabels('<Label htmlFor="owner">Owner</Label>')).toBe(0)
    expect(countUnboundLabels('<Label>Days</Label> {/* label-group-ok: heads a row */}')).toBe(0)
  })

  it('no file above its baseline, and the baseline only goes down', () => {
    const counts: Record<string, number> = {}
    for (const file of sources(SRC)) {
      const n = countUnboundLabels(readFileSync(file, 'utf8'))
      if (n > 0) counts[relative(SRC, file)] = n
    }
    if (UPDATE) {
      const sorted = Object.fromEntries(
        Object.entries(counts).sort(([a], [b]) => a.localeCompare(b))
      )
      writeFileSync(DEBT_FILE, JSON.stringify(sorted, null, 2) + '\n')
      return
    }
    const baseline = debt as Record<string, number>
    const above = Object.entries(counts)
      .filter(([file, n]) => n > (baseline[file] ?? 0))
      .map(([file, n]) => `${file}: ${n} (baseline ${baseline[file] ?? 0})`)
    const below = Object.entries(baseline)
      .filter(([file, n]) => (counts[file] ?? 0) < n)
      .map(([file, n]) => `${file}: ${counts[file] ?? 0} (baseline ${n}), lower the baseline`)
    expect(above).toEqual([])
    expect(below).toEqual([])
  })
})
