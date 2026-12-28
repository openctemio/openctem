import { describe, expect, it } from 'vitest'
import en from '@/lib/i18n/dictionaries/en/findings.json'
import vi from '@/lib/i18n/dictionaries/vi/findings.json'

// The reasons stand under each other in one list, some with two sentences.
describe('the reasons why a check cannot run', () => {
  it.each([
    ['en', en],
    ['vi', vi],
  ] as [string, Record<string, string>][])('all end with a full stop (%s)', (_lang, texts) => {
    const reasons = Object.entries(texts).filter(([key]) =>
      key.startsWith('findings.verification.reason.')
    )
    expect(reasons.length).toBeGreaterThan(20)
    expect(reasons.filter(([, text]) => !text.endsWith('.'))).toEqual([])
  })
})
