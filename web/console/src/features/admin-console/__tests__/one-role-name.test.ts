/**
 * UX-354: the console calls the role by one name, platform owner, in every
 * message (the approvals page, the elevate menu and a refused change alike).
 */
import { describe, expect, it } from 'vitest'
import en from '@/lib/i18n/dictionaries/en/admin.json'
import vi from '@/lib/i18n/dictionaries/vi/admin.json'

describe('platform owner wording', () => {
  it('never says super admin', () => {
    for (const v of Object.values(en)) expect(v).not.toMatch(/super admin/i)
    for (const v of Object.values(vi)) expect(v).not.toMatch(/quản trị viên cấp cao/i)
  })
})
