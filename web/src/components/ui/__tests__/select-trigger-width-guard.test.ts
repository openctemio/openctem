/**
 * Governance: a select trigger is as wide as what it shows (the kit's
 * `w-fit`). A fixed width (`w-40`, `w-[150px]`, `min-w-[8rem]`) on a select
 * that is not a form field left most of it empty: the findings Group select
 * stood about 300 px wide for the one word "Group", its list as wide (owner
 * report 2026-12-01). Toolbar selects that show an icon and a value are one
 * component, `ToolbarSelect` (`features/shared/components/toolbar-select.tsx`);
 * a plain select sizes to its value.
 *
 * A trigger with an `id` is a form field bound to its label: a form may give
 * its fields one width so they line up. Everything else with a fixed width is
 * counted per file below; the counts only go down. The layout matrix kind
 * `controlDeadRoom` measures the same defect on the rendered page.
 */
import { describe, it, expect } from 'vitest'
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'

const WEB = join(__dirname, '../../../..')

/** Unlabelled selects that still set a width (row editors, picker columns). Only goes down. */
const DEBT: Record<string, number> = {
  'src/features/access-control/components/group-detail-sheet/roles-tab.tsx': 1,
  'src/features/asset-groups/components/create-group/add-assets-step.tsx': 1,
  'src/features/asset-groups/components/edit-group/add-assets-dialog.tsx': 1,
  'src/features/assets/components/asset-attribute-sources-section.tsx': 1,
  'src/features/assets/components/asset-sources-settings.tsx': 1,
  'src/features/assets/components/asset-timeline.tsx': 2,
  'src/features/components/components/component-detail-view.tsx': 1,
  'src/features/findings/components/lifecycle/condition-editor.tsx': 2,
  'src/features/import-mappings/components/mapping-table.tsx': 2,
  'src/features/integrations/components/ticketing-row-actions.tsx': 1,
  'src/features/license-policy/components/license-policy-form.tsx': 1,
  'src/features/notifications/components/channel-message-settings.tsx': 2,
  'src/features/organization/components/domain-signup-policies.tsx': 1,
  'src/features/organization/components/join-requests-card.tsx': 1,
  'src/features/pentest/components/campaign-completion-card.tsx': 1,
  'src/features/pentest/components/campaign-create-wizard.tsx': 2,
  'src/features/pentest/components/campaign-detail-sheet.tsx': 2,
  'src/features/pentest/components/checklist-item.tsx': 2,
  'src/features/programs/components/program-notifications.tsx': 1,
  'src/features/repositories/components/repository-workspace.tsx': 2,
  'src/features/scans/components/approval/approval-rule-editor.tsx': 4,
  'src/features/scans/components/target-picker/asset-source.tsx': 2,
  // The data table's page-size select belongs to the table sizing work.
  'src/features/shared/components/data-table/data-table.tsx': 1,
  // The one shared toolbar select: a min and max around its content.
  'src/features/shared/components/toolbar-select.tsx': 1,
}

function* tsxFiles(dir: string): Generator<string> {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name)
    if (name === 'node_modules' || name === '__tests__' || name === '.next') continue
    if (statSync(p).isDirectory()) yield* tsxFiles(p)
    else if (name.endsWith('.tsx') && !name.includes('.test.')) yield p
  }
}

// The opening tag, allowing `=>` inside its props.
const TAG = /<SelectTrigger\b([^>]*?(?:=>[^>]*?)*)>/g
// A width that is not the content's: w-40, w-[150px], min-w-[8rem], sm:w-56.
// w-full, w-auto, w-fit, min-w-0 and max-w-* are fine.
const FIXED = /(?:^|[\s'"`])(?:[a-z0-9@/-]+:)*(?:min-w-(?!0\b)(?:\d|\[)|w-(?:\d|\[))/

function fixedWidthTriggers(): Record<string, number> {
  const out: Record<string, number> = {}
  for (const dir of ['src', 'console/src']) {
    for (const file of tsxFiles(join(WEB, dir))) {
      const rel = relative(WEB, file)
      if (rel.startsWith('src/components/ui/')) continue
      const text = readFileSync(file, 'utf8')
      for (const m of text.matchAll(TAG)) {
        if (/\bid=/.test(m[1])) continue
        const cls = m[1].match(/className=(?:"[^"]*"|\{[^}]*\})/)
        if (cls && FIXED.test(cls[0])) out[rel] = (out[rel] ?? 0) + 1
      }
    }
  }
  return out
}

describe('select trigger widths', () => {
  const found = fixedWidthTriggers()

  it('size to their content outside forms (no new fixed widths)', () => {
    const over = Object.entries(found)
      .filter(([file, n]) => n > (DEBT[file] ?? 0))
      .map(([file, n]) => `${file}: ${n} (allowed ${DEBT[file] ?? 0})`)
    expect(over).toEqual([])
  })

  it('lowers the debt when a file is cleaned', () => {
    const stale = Object.entries(DEBT)
      .filter(([file, n]) => (found[file] ?? 0) < n)
      .map(([file, n]) => `${file}: ${found[file] ?? 0} (listed ${n})`)
    expect(stale).toEqual([])
  })

  it('catches the patterns it is for', () => {
    for (const cls of ['w-40', 'w-[150px]', 'w-auto sm:w-[150px]', 'w-auto min-w-[8rem]'])
      expect(FIXED.test(`className="${cls}"`), cls).toBe(true)
    for (const cls of ['w-full', 'w-auto', 'gap-2 max-md:hidden', 'min-w-0 flex-1 sm:max-w-72'])
      expect(FIXED.test(`className="${cls}"`), cls).toBe(false)
  })
})
