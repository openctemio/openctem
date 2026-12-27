import { describe, expect, it } from 'vitest'

import en from '@/lib/i18n/dictionaries/en/aiWork.json'
import vi from '@/lib/i18n/dictionaries/vi/aiWork.json'
import { NOTICE_REASONS, noticeText } from '../notice-text'

const back = (_key: string, fallback: string) => fallback

describe('the words of a notice', () => {
  it.each(NOTICE_REASONS)('%s has a title and a next step in both languages', (reason) => {
    for (const part of ['title', 'text']) {
      const key = `aiWork.notice.${reason}.${part}`
      expect((en as Record<string, string>)[key], `en ${key}`).toBeTruthy()
      expect((vi as Record<string, string>)[key], `vi ${key}`).toBeTruthy()
    }
    // The English fallback in the code and the catalog say the same.
    const text = noticeText(back, reason)
    expect((en as Record<string, string>)[`aiWork.notice.${reason}.title`]).toBe(text.title)
    expect((en as Record<string, string>)[`aiWork.notice.${reason}.text`]).toBe(text.text)
  })

  it('says "Waiting" only for what goes on by itself', () => {
    const waits = NOTICE_REASONS.filter((r) => noticeText(back, r).title.startsWith('Waiting'))
    expect(waits).toEqual(['budget', 'provider', 'model_away', 'outside_hours'])
  })
})
