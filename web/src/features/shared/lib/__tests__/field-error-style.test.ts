/**
 * One look for a message under a field: `FieldError`
 * (features/shared/components/forms/field-error.tsx). A form that drew its
 * own `<p role="alert" className="text-sm text-destructive">` showed two
 * errors of one press in two sizes (New pool: 12 px and 14 px).
 *
 * What is counted: an element marked `role="alert"` whose class names set
 * `text-destructive`, written by hand (the opening tag on one line, or its
 * attributes on the lines under it). Files written before the rule are listed
 * in field-error-style-debt.json:
 *
 * - a file that is not listed may have none;
 * - a listed file may not go above its count;
 * - a listed file that went below its count must lower it (regenerate with
 *   UPDATE_FIELD_ERROR_DEBT=1, then review the diff: counts only go down).
 *
 *   UPDATE_FIELD_ERROR_DEBT=1 npx vitest run src/features/shared/lib/__tests__/field-error-style.test.ts
 */
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'
import debt from './field-error-style-debt.json'

const WEB = join(__dirname, '..', '..', '..', '..', '..')
const ROOTS = [join(WEB, 'src'), join(WEB, 'console', 'src')].filter((d) => existsSync(d))
const DEBT_FILE = join(__dirname, 'field-error-style-debt.json')
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries', 'node_modules'])
/** The shared component itself. */
const OWNER = join('src', 'features', 'shared', 'components', 'forms', 'field-error.tsx')

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP_DIR.has(name) ? [] : sources(path)
    if (/\.(test|spec|stories)\.tsx$/.test(name)) return []
    return name.endsWith('.tsx') ? [path] : []
  })
}

/** An opening tag (up to its `>`, at most a few lines) with an alert role and a destructive colour. */
const TAG_RE = /<[a-z]+\b(?:[^<>]|=>){0,400}?>/g

export function handDrawnAlerts(text: string): number {
  let n = 0
  for (const m of text.matchAll(TAG_RE)) {
    const tag = m[0]
    if (/\brole="alert"/.test(tag) && /\btext-destructive\b/.test(tag)) n++
  }
  return n
}

function measure(): Record<string, number> {
  const found: Record<string, number> = {}
  for (const root of ROOTS) {
    for (const file of sources(root)) {
      const rel = relative(WEB, file)
      if (rel === OWNER) continue
      const n = handDrawnAlerts(readFileSync(file, 'utf8'))
      if (n > 0) found[rel] = n
    }
  }
  return Object.fromEntries(Object.entries(found).sort(([a], [b]) => a.localeCompare(b)))
}

describe('a field error has one look', () => {
  it('finds a hand-drawn error line and leaves the others', () => {
    expect(handDrawnAlerts('<p role="alert" className="text-sm text-destructive">x</p>')).toBe(1)
    expect(
      handDrawnAlerts('<p\n  id="a"\n  role="alert"\n  className="mt-2 text-destructive"\n>x</p>')
    ).toBe(1)
    expect(handDrawnAlerts('<FieldError id="a" error={e} />')).toBe(0)
    expect(handDrawnAlerts('<p className="text-sm text-destructive">x</p>')).toBe(0)
    expect(handDrawnAlerts('<div role="alert" className="rounded border">x</div>')).toBe(0)
  })

  it('no hand-drawn field error beyond the recorded debt', () => {
    const current = measure()
    if (process.env.UPDATE_FIELD_ERROR_DEBT) {
      writeFileSync(DEBT_FILE, `${JSON.stringify(current, null, 2)}\n`)
      return
    }
    const recorded = debt as Record<string, number>
    const added = Object.entries(current)
      .filter(([file, n]) => n > (recorded[file] ?? 0))
      .map(([file, n]) => `${file}: ${n} hand-drawn error line(s), allowed ${recorded[file] ?? 0}`)
    expect(added, 'draw the message under a field with FieldError (field-error.tsx)').toEqual([])
    const stale = Object.entries(recorded)
      .filter(([file, n]) => (current[file] ?? 0) < n)
      .map(([file, n]) => `${file}: recorded ${n}, now ${current[file] ?? 0}`)
    expect(stale, 'lower the debt: run with UPDATE_FIELD_ERROR_DEBT=1').toEqual([])
  })
})
