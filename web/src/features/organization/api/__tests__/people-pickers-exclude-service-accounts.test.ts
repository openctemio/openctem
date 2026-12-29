/**
 * A picker that adds a person somewhere (team, role, campaign, task owner,
 * asset owner) lists people who can sign in. A service account has a made-up
 * address and cannot act, so offering it was a trap. Every such picker passes
 * `account: 'person'` to the members list.
 */
import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

const PICKERS = [
  'features/pentest/components/add-team-member-dialog.tsx',
  'features/pentest/components/campaign-create-wizard.tsx',
  'features/access-control/components/group-detail-sheet/add-member-dialog.tsx',
  'features/access-control/components/add-member-to-role-dialog.tsx',
  'features/remediation-hub/components/task-people.tsx',
  'features/assets/components/asset-owners-tab.tsx',
]

describe('people pickers', () => {
  for (const file of PICKERS) {
    it(`${file} lists people only`, () => {
      const src = readFileSync(join(process.cwd(), 'src', file), 'utf8')
      expect(src).toMatch(/account: 'person'/)
    })
  }
})
