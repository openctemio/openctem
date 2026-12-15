/**
 * A button that is off because something is missing must say what. A form
 * therefore keeps its main button pressable and marks the missing fields on
 * press (`fieldErrorProps`, `FieldError`, `focusFirstInvalid` in
 * features/shared/components/forms/field-error.tsx); a confirm that waits
 * for a reason keeps it off but says so (`useReasonNeeded`,
 * `ReasonNeededHint` in components/ui/reason-needed.tsx). A file that uses
 * the reason hint is not counted.
 *
 * What is counted: a `disabled={...}` on one line whose condition is a
 * missing value (`!x.trim()`, `!canSubmit`, `!isValid`, a trimmed value kept
 * in a variable such as `!trimmed` or `!noteTrimmed`, or a bare text value
 * such as `!note`, `!reason`, `!name`, ...). Buttons written
 * before the rule are listed in silent-disabled-submit-debt.json:
 *
 * - a file that is not listed may have none;
 * - a listed file may not go above its count;
 * - a listed file that went below its count must lower it (regenerate with
 *   UPDATE_SILENT_DISABLED_DEBT=1, then review the diff: counts only go down).
 *
 *   UPDATE_SILENT_DISABLED_DEBT=1 npx vitest run src/features/shared/lib/__tests__/silent-disabled-submit.test.ts
 */
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'
import debt from './silent-disabled-submit-debt.json'

const WEB = join(__dirname, '..', '..', '..', '..', '..')
const ROOTS = [join(WEB, 'src'), join(WEB, 'console', 'src')].filter((d) => existsSync(d))
const DEBT_FILE = join(__dirname, 'silent-disabled-submit-debt.json')
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries', 'node_modules'])

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP_DIR.has(name) ? [] : sources(path)
    if (/\.(test|spec|stories)\.tsx$/.test(name)) return []
    return name.endsWith('.tsx') ? [path] : []
  })
}

/** `disabled={...}` on one line whose condition is a value that is missing. */
const MISSING_RE =
  /\bdisabled=\{[^}\n]*(?:\.trim\(\)|!can(?:Submit|Save|Create|Add|Send)\b|!isValid\b|!formState\.isValid\b|!valid\b|hasRequiredEmpty|(?<!!)!(?:[a-z]\w*Trimmed|trimmed|note|reason|comment|justification|title|name)\b)[^}\n]*\}/g
/** The file says why its button is off (components/ui/reason-needed.tsx). */
const SAYS_WHY_RE = /from '@\/components\/ui\/reason-needed'/

export function silentDisabled(text: string): number {
  if (SAYS_WHY_RE.test(text)) return 0
  return [...text.matchAll(MISSING_RE)].length
}

function measure(): Record<string, number> {
  const found: Record<string, number> = {}
  for (const root of ROOTS) {
    for (const file of sources(root)) {
      const n = silentDisabled(readFileSync(file, 'utf8'))
      if (n > 0) found[relative(WEB, file)] = n
    }
  }
  return Object.fromEntries(Object.entries(found).sort(([a], [b]) => a.localeCompare(b)))
}

describe('a button that waits for a value says what is missing', () => {
  it('finds a button turned off on a missing value, and leaves the others', () => {
    expect(silentDisabled('<Button disabled={isSubmitting || !note.trim()}>')).toBe(1)
    expect(silentDisabled('<Button onClick={save} disabled={!canSubmit}>')).toBe(1)
    expect(silentDisabled('<Button disabled={saving || hasRequiredEmpty}>')).toBe(1)
    // The value trimmed into a variable first (the finding page's Mark fixed).
    expect(silentDisabled('<Button disabled={!trimmed} onClick={save}>')).toBe(1)
    expect(silentDisabled('<Button disabled={busy || !reasonTrimmed}>')).toBe(1)
    expect(silentDisabled('<Button disabled={!note || saving}>')).toBe(1)
    expect(silentDisabled('<Button disabled={!nameValid}>')).toBe(0)
    expect(silentDisabled('<Button disabled={!!reason && other}>')).toBe(0)
    expect(silentDisabled('<Button disabled={isSubmitting}>')).toBe(0)
    expect(silentDisabled('<Button disabled={!canEdit}>')).toBe(0)
    expect(
      silentDisabled(
        "import { useReasonNeeded } from '@/components/ui/reason-needed'\n<Button disabled={!reason.trim()}>"
      )
    ).toBe(0)
  })

  it('no button is turned off on a missing value beyond the recorded debt', () => {
    const current = measure()
    if (process.env.UPDATE_SILENT_DISABLED_DEBT) {
      writeFileSync(DEBT_FILE, `${JSON.stringify(current, null, 2)}\n`)
      return
    }
    const recorded = debt as Record<string, number>
    const added = Object.entries(current)
      .filter(([file, n]) => n > (recorded[file] ?? 0))
      .map(
        ([file, n]) =>
          `${file}: ${n} button(s) off on a missing value, allowed ${recorded[file] ?? 0}`
      )
    expect(
      added,
      'keep the button pressable and mark what is missing on press (field-error.tsx), or say why it is off (reason-needed.tsx)'
    ).toEqual([])
    const stale = Object.entries(recorded)
      .filter(([file, n]) => (current[file] ?? 0) < n)
      .map(([file, n]) => `${file}: recorded ${n}, now ${current[file] ?? 0}`)
    expect(stale, 'lower the debt: run with UPDATE_SILENT_DISABLED_DEBT=1').toEqual([])
  })
})
