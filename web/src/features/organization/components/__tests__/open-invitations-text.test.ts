import { describe, expect, it } from 'vitest'

import { getDictionary, translate } from '@/lib/i18n'

const text = (locale: 'en' | 'vi', open: number) =>
  translate(getDictionary(locale), 'org.invite.code.INVITATIONS_TOO_MANY_OPEN', undefined, {
    open,
    limit: 1,
  })

describe('the refusal at the limit of open invitations', () => {
  it('counts one invitation and several correctly', () => {
    expect(text('en', 1)).toMatch(/^1 invitation is open and the limit is 1\./)
    expect(text('en', 7)).toMatch(/^7 invitations are open and the limit is 1\./)
    expect(text('vi', 1)).toMatch(/1/)
    expect(text('vi', 7)).not.toMatch(/[{}]/)
  })
})
