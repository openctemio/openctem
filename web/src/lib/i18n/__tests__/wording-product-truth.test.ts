/**
 * The server evaluates assignment rules with the HIGHEST priority number
 * first, so no text may say a lower number wins. Dictionaries and the English
 * fallbacks in the code are checked together.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it, expect } from 'vitest'
import enOrg from '../dictionaries/en/org.json'
import viOrg from '../dictionaries/vi/org.json'

const KEYS = ['org.assignmentRules.priorityHint', 'org.teamsPage.rulesDesc'] as const
const root = join(__dirname, '../../..')
const SOURCES = [
  'features/access-control/components/assignment-rules-section.tsx',
  'app/(dashboard)/settings/teams/page.tsx',
]

describe('assignment rule priority wording', () => {
  it.each(KEYS)('English %s says the higher number goes first', (key) => {
    const text = (enOrg as Record<string, string>)[key]
    expect(text).not.toMatch(/lower/i)
    expect(text).toMatch(/higher/i)
  })

  it.each(KEYS)('Vietnamese %s says the larger number goes first', (key) => {
    const text = (viOrg as Record<string, string>)[key]
    expect(text).not.toMatch(/nhỏ/i)
    expect(text).toMatch(/lớn/i)
  })

  it.each(SOURCES)('%s keeps no "lower number" fallback', (file) => {
    expect(readFileSync(join(root, file), 'utf8')).not.toMatch(/lower number/i)
  })
})

describe('path discovery switched-off action', () => {
  it.each(['en', 'vi'] as const)('%s says where the switch is', async (lang) => {
    const dict = (await import(`../dictionaries/${lang}/serverText.json`)).default as Record<
      string,
      string
    >
    const text = dict['serverText.coverage.action.switched_off']
    expect(text).toContain(
      lang === 'en' ? 'Settings > Scope > Advanced' : 'Cài đặt > Phạm vi > Nâng cao'
    )
    expect(text).not.toContain('/api/v1')
  })
})
