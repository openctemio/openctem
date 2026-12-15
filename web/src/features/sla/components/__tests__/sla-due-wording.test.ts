import { describe, expect, it } from 'vitest'
import { translate, registerDictionary } from '@/lib/i18n'
import en from '@/lib/i18n/dictionaries/en/findings.json'
import vi from '@/lib/i18n/dictionaries/vi/findings.json'

// The SLA cell says whole words in both languages, never "d" or "h", and
// "1 day" for one (the audit found "295 d overdue").
describe('SLA due wording', () => {
  it('reads whole words with a plural in English', () => {
    registerDictionary('en', en as Record<string, string>)
    const t = (k: string, count: number) =>
      translate(en as Record<string, string>, k, undefined, { count }, 'en')
    expect(t('findings.slaDue.overdueDays', 295)).toBe('295 days overdue')
    expect(t('findings.slaDue.overdueDays', 1)).toBe('1 day overdue')
    expect(t('findings.slaDue.leftHours', 3)).toBe('In 3 hours')
    expect(t('findings.slaDue.leftHours', 1)).toBe('In 1 hour')
  })

  it('no English SLA text uses a bare d or h unit', () => {
    for (const [k, v] of Object.entries(en as Record<string, string>)) {
      if (k.startsWith('findings.slaDue.')) expect(v, k).not.toMatch(/\d\s?[dh]\b|# [dh]\b/)
    }
  })

  it('keeps the Vietnamese words', () => {
    const d = vi as Record<string, string>
    expect(d['findings.slaDue.overdueDays']).toBe('Trễ {count} ngày')
    expect(d['findings.slaDue.overdueDaysMax']).toBe('Trễ 999+ ngày')
  })
})
