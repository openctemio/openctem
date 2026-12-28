/**
 * Gate: clicking "Add rule" anywhere offers suggested rules first, through
 * the one shared component (server/docs/architecture/rule-suggestions.md).
 *
 * - A form where a person adds a rule, a policy, an exception, a window or a
 *   mapping is found by its i18n keys (".addRule", ".newRule", ".create",
 *   ".newTitle", ...) or by literal "Add rule" text. Each one is either
 *   wired (it, or the dialog it opens, renders the shared
 *   `RuleSuggestions`), still pending (listed below, the list only shrinks),
 *   or not a rule form (listed with the reason).
 * - Only the shared component reads /api/v1/rule-suggestions.
 */
import { describe, it, expect } from 'vitest'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'

const WEB = join(__dirname, '..', '..', '..', '..', '..')
const SHARED = "from '@/features/shared/components/rule-suggestions'"
const SHARED_FILE = join('src', 'features', 'shared', 'components', 'rule-suggestions', 'index.tsx')

/** Add-rule surface -> the file that renders the suggestions for it. */
const WIRED: Record<string, string> = {
  'src/features/scans/components/approval/scan-approval-settings.tsx':
    'src/features/scans/components/approval/approval-rule-editor.tsx',
  'src/features/scans/components/approval/approval-rule-editor.tsx':
    'src/features/scans/components/approval/approval-rule-editor.tsx',
  'src/features/access-control/components/group-detail-sheet/scope-rules-tab.tsx':
    'src/features/access-control/components/group-detail-sheet/scope-rule-dialog.tsx',
  'src/features/access-control/components/group-detail-sheet/scope-rule-dialog.tsx':
    'src/features/access-control/components/group-detail-sheet/scope-rule-dialog.tsx',
  'src/features/license-policy/components/license-policy-form.tsx':
    'src/features/license-policy/components/license-policy-form.tsx',
  'src/app/(dashboard)/settings/sla-policies/page.tsx':
    'src/features/sla/components/sla-policy-dialog.tsx',
  'src/features/sla/components/sla-policy-dialog.tsx':
    'src/features/sla/components/sla-policy-dialog.tsx',
  'src/features/scan-windows/components/scan-windows-panel.tsx':
    'src/features/scan-windows/components/policy-dialog.tsx',
  'src/features/scan-windows/components/policy-dialog.tsx':
    'src/features/scan-windows/components/policy-dialog.tsx',
  'src/features/access-control/components/assignment-rules-section.tsx':
    'src/features/access-control/components/assignment-rules-section.tsx',
  'src/app/(dashboard)/(mobilization)/exceptions/page.tsx':
    'src/features/exceptions/components/suppression-form-dialog.tsx',
  'src/features/exceptions/components/suppression-form-dialog.tsx':
    'src/features/exceptions/components/suppression-form-dialog.tsx',
  'src/app/(dashboard)/(prioritization)/priority-rules/page.tsx':
    'src/app/(dashboard)/(prioritization)/priority-rules/page.tsx',
  'src/features/scope/components/scope-exclusion-dialog.tsx':
    'src/features/scope/components/scope-exclusion-dialog.tsx',
  'src/features/ci-runners/components/ci-gate-settings.tsx':
    'src/features/ci-runners/components/ci-gate-settings.tsx',
  'src/features/integrations/components/routing-rules-dialog.tsx':
    'src/features/integrations/components/routing-rules-dialog.tsx',
  'src/features/content-rules/components/content-rules-panel.tsx':
    'src/features/content-rules/components/content-rule-dialog.tsx',
  'src/features/content-rules/components/content-rule-dialog.tsx':
    'src/features/content-rules/components/content-rule-dialog.tsx',
  'src/features/ticket-mapping/components/field-mapping-button.tsx':
    'src/features/ticket-mapping/components/create-mapping-dialog.tsx',
}

/** Add-rule surfaces whose suggestions are not built yet. Only shrinks. */
const PENDING = [
  'src/features/import-mappings/components/import-mapping-editor.tsx',
  'src/features/import-mappings/components/import-mapping-list-view.tsx',
  'src/features/import-mappings/components/mapping-table.tsx',
  'src/features/integrations/components/ticketing-row-actions.tsx',
  'src/features/ticket-mapping/components/workflow-mapper.tsx',
  'console/src/app/(console)/scanning/target-mappings/page.tsx',
  'console/src/features/admin-console/components/target-mapping-dialog.tsx',
]

/** Matched by the keys but not a form that adds a rule. */
const NOT_A_RULE_FORM: Record<string, string> = {
  'src/features/findings/components/bulk-dismiss-dialog.tsx':
    'links to the suppression form ("Create a rule instead"), which is the rule form',
  'src/features/ticket-mapping/components/field-mapper.tsx':
    'adds a field to sync inside a mapping, not a rule',
  'src/features/ticket-mapping/components/transform-editor.tsx':
    'adds a value transform step inside a field mapping',
  'src/features/integrations/components/ticket-create-policy-dialog.tsx':
    'edits the one issue-creation policy of an integration (thresholds and the status to wait for); the matched key ticketPolicy.fromStatus.new names a finding status, not an add action',
}

const KEY = /\bt\(\s*['"]([\w.]+)['"]/g
const LAST =
  /\.(add|new|create)(Rule|Policy|Exception|Window|Mapping|ResolutionRule|AssetRule|FindingRule|Title|Scoped)?$/
const NOUN = /rule|polic|exception|window|mapping|exclusion|suppress/i
const LITERAL = />\s*(Add|New|Create) (a )?(routing )?rule\s*</

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name)
    if (statSync(p).isDirectory()) {
      if (name === '__tests__' || name === 'node_modules' || name === 'i18n') continue
      walk(p, out)
    } else if (/\.tsx?$/.test(name) && !/\.test\./.test(name)) {
      out.push(p)
    }
  }
  return out
}

function addRuleSurfaces(): string[] {
  const files = [...walk(join(WEB, 'src')), ...walk(join(WEB, 'console', 'src'))]
  return files
    .filter((f) => {
      const src = readFileSync(f, 'utf8')
      if (LITERAL.test(src)) return true
      for (const m of src.matchAll(KEY)) if (LAST.test(m[1]) && NOUN.test(m[1])) return true
      return false
    })
    .map((f) => relative(WEB, f))
    .sort()
}

describe('rule suggestions gate', () => {
  it('every add-rule surface is wired, pending or explained', () => {
    const known = new Set([...Object.keys(WIRED), ...PENDING, ...Object.keys(NOT_A_RULE_FORM)])
    expect(addRuleSurfaces().filter((f) => !known.has(f))).toEqual([])
  }, 60_000)

  it('wired surfaces render the shared suggestions', () => {
    const missing = [...new Set(Object.values(WIRED))].filter((f) => {
      const src = readFileSync(join(WEB, f), 'utf8')
      return !(src.includes(SHARED) && /<RuleSuggestions\b/.test(src))
    })
    expect(missing).toEqual([])
  })

  it('a wired surface is not also pending, and pending files still exist', () => {
    expect(PENDING.filter((f) => f in WIRED)).toEqual([])
    const found = new Set(addRuleSurfaces())
    // A pending file that no longer adds a rule leaves the list.
    expect(PENDING.filter((f) => !found.has(f))).toEqual([])
  }, 60_000)

  it('only the shared component reads the suggestions API', () => {
    const files = [...walk(join(WEB, 'src')), ...walk(join(WEB, 'console', 'src'))]
    const offenders = files
      .filter((f) => !f.endsWith(SHARED_FILE))
      .filter((f) => readFileSync(f, 'utf8').includes('/api/v1/rule-suggestions'))
      .map((f) => relative(WEB, f))
    expect(offenders).toEqual([])
  }, 60_000)
})
