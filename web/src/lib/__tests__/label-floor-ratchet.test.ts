/**
 * Labels are 12px or more (owner rule: "labels >= 12px via label
 * primitives"). The scale's smallest step is text-xs / text-cap (12px); a
 * hand-set arbitrary size below it (`text-[10px]`, `text-[11px]`,
 * `text-[0.65rem]`) shrinks a chip or a note under the floor, often by
 * overriding a kit Badge. check-page-anatomy.sh refuses such a size on added
 * lines; this ratchet keeps the existing ones from growing and makes them
 * shrink:
 *
 * - a file that is not in label-floor-debt.json may hold no such size;
 * - a listed file may not go above its count;
 * - a listed file that went below its count must lower it, so the gain is
 *   kept (regenerate with UPDATE_LABEL_FLOOR_DEBT=1, see below).
 *
 * Escape hatch for a real exception (a chart axis, a canvas edge label): an
 * `anatomy-ok: <reason>` comment on the line, as for check-page-anatomy.sh.
 *
 *   UPDATE_LABEL_FLOOR_DEBT=1 npx vitest run src/lib/__tests__/label-floor-ratchet.test.ts
 */
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'
import debt from './label-floor-debt.json'

const SRC = join(__dirname, '..', '..')
const DEBT_FILE = join(__dirname, 'label-floor-debt.json')
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries'])

/** An arbitrary font size under 12px: 1-11px, or a rem/em value under 0.75. */
export const SUB_FLOOR =
  /\btext-\[(?:(?:[1-9]|1[01])(?:\.\d+)?px|0?\.(?:[0-6]\d*|7[0-4]\d*)r?em)\]/g

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP_DIR.has(name) ? [] : sources(path)
    if (/\.(test|spec|stories)\.tsx?$/.test(name)) return []
    return name.endsWith('.tsx') ? [path] : []
  })
}

export function countSubFloor(text: string): number {
  return text
    .split('\n')
    .filter((line) => !line.includes('anatomy-ok:'))
    .reduce((n, line) => n + (line.match(SUB_FLOOR)?.length ?? 0), 0)
}

function census(): Record<string, number> {
  const out: Record<string, number> = {}
  for (const file of sources(SRC)) {
    const n = countSubFloor(readFileSync(file, 'utf8'))
    if (n) out[relative(SRC, file)] = n
  }
  return out
}

const baseline = debt as Record<string, number>

describe('label floor ratchet', () => {
  it('reads the sizes under 12px', () => {
    expect(countSubFloor('<Badge className="text-[10px]">')).toBe(1)
    expect(countSubFloor('<span className="text-[11px] text-[0.65rem]">')).toBe(2)
    expect(countSubFloor('<span className="text-[12px] text-[0.75rem] text-xs">')).toBe(0)
    expect(countSubFloor('<text className="text-[10px]" /> {/* anatomy-ok: axis */}')).toBe(0)
  })

  const found = census()

  if (process.env.UPDATE_LABEL_FLOOR_DEBT === '1') {
    it('writes the baseline', () => {
      const sorted = Object.fromEntries(
        Object.entries(found).sort(([a], [b]) => a.localeCompare(b))
      )
      writeFileSync(DEBT_FILE, JSON.stringify(sorted, null, 2) + '\n')
    })
    return
  }

  it('adds no text size under 12px', () => {
    const grown = Object.entries(found)
      .filter(([file, n]) => n > (baseline[file] ?? 0))
      .map(([file, n]) => `${file}: ${n} (allowed ${baseline[file] ?? 0})`)
    expect(
      grown,
      'Use the scale (text-xs / text-cap, 12px) or the kit Badge/Marker size instead of a smaller arbitrary size'
    ).toEqual([])
  })

  it('keeps every gain (lower the baseline when a file shrinks)', () => {
    const stale = Object.entries(baseline)
      .filter(([file, n]) => (found[file] ?? 0) < n)
      .map(([file, n]) => `${file}: ${found[file] ?? 0} (baseline ${n})`)
    expect(stale, 'Run with UPDATE_LABEL_FLOOR_DEBT=1 and commit label-floor-debt.json').toEqual([])
  })
})
