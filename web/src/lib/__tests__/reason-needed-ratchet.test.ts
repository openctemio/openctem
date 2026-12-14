/**
 * A confirm button that stays off until a reason is typed says so: the
 * shared hint of `@/components/ui/reason-needed` under the field, as the
 * button's description and as its DisabledReason. A button that is only
 * `disabled={... !reason.trim()}` leaves the person guessing why Confirm is
 * grey (the scan approval "Change scan approval?" dialog, the exception
 * Reject dialog).
 *
 * `ConfirmDialog` with `reason={{ required: true }}` and `QueueReasonDialog`
 * carry the hint themselves. A file that writes its own reason dialog imports
 * the hint, or is listed below. The list may only shrink: a new file may not
 * join it, and a listed file that got the hint (or lost its reason-gated
 * button) must be taken off.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'

const SRC = join(__dirname, '..', '..')
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries', 'node_modules'])

/** `disabled={busy || !reason.trim()}`, `disabled={!rejectReason.trim()}`, ... */
const REASON_GATED = /disabled=\{[^}\n]*!\s*[A-Za-z]*[rR]eason[A-Za-z]*\.trim\(\)/
const HAS_HINT = /from '@\/components\/ui\/reason-needed'/

/** Reason dialogs not yet moved to the shared hint. */
const WITHOUT_HINT = [
  'app/(dashboard)/(scoping)/crown-jewels/page.tsx',
  'features/attack-surface/components/easm-rule-dialog.tsx',
  'features/content-catalog/components/requests-tab.tsx',
  'features/exposures/components/exposure-severity-dialog.tsx',
  'features/exposures/components/exposure-state-actions.tsx',
  'features/findings/components/detail/severity-provenance.tsx',
  'features/findings/components/verify-group-actions.tsx',
  'features/organization/components/personal-accounts-card.tsx',
  'features/remediation-hub/components/add-findings-to-task-dialog.tsx',
  'features/scope/components/scope-intrusive-settings.tsx',
]

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP_DIR.has(name) ? [] : sources(path)
    if (/\.(test|spec|stories)\.tsx?$/.test(name)) return []
    return name.endsWith('.tsx') ? [path] : []
  })
}

describe('a button that waits for a reason says so', () => {
  const silent = sources(SRC)
    .filter((path) => {
      const text = readFileSync(path, 'utf8')
      return REASON_GATED.test(text) && !HAS_HINT.test(text)
    })
    .map((path) => relative(SRC, path).split('\\').join('/'))
    .sort()

  it('no new reason-gated button without the shared hint', () => {
    expect(silent.filter((f) => !WITHOUT_HINT.includes(f))).toEqual([])
  })

  it('the list of files without the hint only shrinks', () => {
    expect(WITHOUT_HINT.filter((f) => !silent.includes(f))).toEqual([])
  })
})
