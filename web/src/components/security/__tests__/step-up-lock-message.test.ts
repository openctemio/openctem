import { describe, expect, it } from 'vitest'
import { formatLockedUntil } from '@/lib/api/locked-until'

import { getDictionary, translate } from '@/lib/i18n'
import { ApiClientError } from '@/lib/api/error-handler'
import type { Translate } from '@/lib/api/error-message'

import { stepUpProofErrorMessage } from '../step-up-dialog'

const en = getDictionary('en')
const tEn: Translate = (k, f, v) => translate(en, k, f, v)

// UX-209: a signed-in step-up on a locked account names the end of the lock
// in the person's own time; without an end it keeps the plain sentence.
describe('stepUpProofErrorMessage on a locked account', () => {
  it('names the end of the lock', () => {
    const until = new Date(Date.now() + 15 * 60 * 1000)
    const err = new ApiClientError('Too many attempts', 'ACCOUNT_LOCKED', 403, {
      params: { until: until.toISOString() },
    })
    const msg = stepUpProofErrorMessage(tEn, err)
    expect(msg).toContain('Too many attempts on this account. Try again after')
    expect(msg).toContain(formatLockedUntil(until.toISOString()) as string)
  })

  it('without an end keeps the plain sentence', () => {
    const err = new ApiClientError('Account is locked', 'ACCOUNT_LOCKED', 403)
    expect(stepUpProofErrorMessage(tEn, err)).toBe(
      'Your account is locked after too many failed attempts. Try again later.'
    )
  })
})
