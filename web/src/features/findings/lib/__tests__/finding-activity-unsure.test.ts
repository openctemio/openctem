import { describe, expect, it } from 'vitest'

import en from '@/lib/i18n/dictionaries/en/findings.json'
import vi from '@/lib/i18n/dictionaries/vi/findings.json'
import type { Activity } from '../../types'
import { describeFindingEvent } from '../finding-activity-items'

const triaged = (code?: string): Activity => ({
  id: 'a',
  type: 'ai_triage',
  actor: 'ai',
  metadata: {
    activityType: 'ai_triage',
    severity: 'medium',
    ai_recommendation: 'Upgrade.',
    false_positive_unsure: code,
  },
  createdAt: '2026-12-22T10:00:00Z',
})
const reader = (dict: Record<string, string>) => (key: string, fallback: string) =>
  dict[key] ?? fallback

// API docs: specs/ai-lowering-second-question.md, R3: the timeline says why.
describe('AI triage that is unsure about a false positive', () => {
  const codes = ['no_independent_evidence', 'second_look_disagrees', 'second_look_missing']
  it.each(codes)('says why in English and Vietnamese: %s', (code) => {
    const key = `findings.activity.aiUnsure.${code}`
    const inEn = describeFindingEvent(triaged(code), reader(en) as never)?.detail
    const inVi = describeFindingEvent(triaged(code), reader(vi) as never)?.detail
    expect(inEn).toBe(`${(en as Record<string, string>)[key]} Upgrade.`)
    expect(inVi).toBe(`${(vi as Record<string, string>)[key]} Upgrade.`)
    expect(inEn).not.toBe(inVi)
    expect(inEn).not.toContain(code)
  })

  it('adds nothing when it is sure, and never shows an unknown code', () => {
    expect(describeFindingEvent(triaged(), reader(en) as never)?.detail).toBe('Upgrade.')
    expect(describeFindingEvent(triaged('later_code'), reader(en) as never)?.detail).toBe(
      'Upgrade.'
    )
  })
})
