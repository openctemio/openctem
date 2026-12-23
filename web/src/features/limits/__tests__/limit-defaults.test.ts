import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'

import { getDictionary, translate } from '@/lib/i18n'
import { limitText, usagePercent } from '../lib/limit-keys'

const text = (locale: 'en' | 'vi', key: 'open_invitations' | 'sensors', limit?: number) =>
  limitText(key, limit, (k, f, v) => translate(getDictionary(locale), k, f, v))

describe('a limit that has a default', () => {
  it('is the number the server applies', () => {
    const go = readFileSync(
      resolve(__dirname, '../../../../../server/pkg/domain/tenant/invitation_lifecycle.go'),
      'utf8'
    )
    const max = /MaxOpenInvitations = (\d+)/.exec(go)?.[1]
    expect(text('en', 'open_invitations', -1)).toBe(`${max} (default)`)
  })

  it('reads the same way in both languages, and a set limit is only its number', () => {
    expect(text('vi', 'open_invitations', undefined)).toBe('500 (mặc định)')
    expect(text('en', 'open_invitations', 20)).toBe('20')
    expect(text('en', 'sensors', -1)).toBe('Unlimited')
    expect(text('vi', 'sensors', -1)).toBe('Không giới hạn')
  })

  it('counts the use against the default', () => {
    expect(usagePercent(250, -1, 'open_invitations')).toBe(50)
    expect(usagePercent(250, -1, 'sensors')).toBeNull()
  })
})
