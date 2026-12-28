import { describe, expect, it } from 'vitest'
import { getDictionary, translate } from '@/lib/i18n'
import type { Translate } from '@/lib/api/error-message'
import { saysSignInLimit } from '../../../../e2e/helpers/sign-in-limit'
import { LOCKED_UNTIL_KEY } from '../locked-until'
import { tooManyAttemptsText } from '../too-many-attempts'

const tFor = (locale: 'en' | 'vi'): Translate =>
  ((key: string, fallback?: string, vars?: Record<string, string | number>) =>
    translate(getDictionary(locale), key, fallback, vars, locale)) as Translate

const NOW = Date.parse('2026-12-24T10:00:00Z')
const text = (value: string | null, locale: 'en' | 'vi' = 'en') =>
  tooManyAttemptsText(tFor(locale), value, NOW)

describe('tooManyAttemptsText', () => {
  it.each([
    ['1', 'Too many attempts. Try again in 1 second.'],
    ['17', 'Too many attempts. Try again in 17 seconds.'],
    ['60', 'Too many attempts. Try again in 1 minute.'],
    ['61', 'Too many attempts. Try again in 2 minutes.'],
    ['Thu, 24 Dec 2026 10:05:00 GMT', 'Too many attempts. Try again in 5 minutes.'],
  ])('says how long to wait for Retry-After %s', (value, expected) => {
    expect(text(value)).toBe(expected)
  })

  it.each([null, '', '0', '-5', 'soon', '999999999', 'Thu, 24 Dec 2026 09:00:00 GMT'])(
    'keeps the general text for %j',
    (value) => {
      expect(text(value)).toBe('Too many attempts. Wait a minute and try again.')
    }
  )

  it('says it in Vietnamese', () => {
    expect(text('17', 'vi')).toBe('Bạn đã thử quá nhiều lần. Hãy thử lại sau 17 giây.')
    expect(text('120', 'vi')).toBe('Bạn đã thử quá nhiều lần. Hãy thử lại sau 2 phút.')
  })

  // The browser tests sign in from one address and wait when the limit is
  // reached: their helper has to know every one of these texts.
  it.each(['1', '17', '61', null])('is known to the browser test helper for %j', (value) => {
    expect(saysSignInLimit(text(value))).toBe(true)
  })

  it('is told apart from a refused password and a locked account', () => {
    const t = tFor('en')
    expect(saysSignInLimit(t('errors.auth.INVALID_CREDENTIALS'))).toBe(false)
    expect(saysSignInLimit(t('errors.auth.ACCOUNT_LOCKED'))).toBe(false)
    expect(saysSignInLimit(t(LOCKED_UNTIL_KEY, undefined, { until: '10:00' }))).toBe(false)
  })
})
