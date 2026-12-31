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
    for (const v of Object.values(vi)) {
      expect(v).not.toMatch(/quản trị (viên )?cấp cao/i)
      expect(v).not.toMatch(/super admin/i)
    }
  })
})

describe('console wording', () => {
  it('calls the console "trang quản trị" and spells "khóa" one way in Vietnamese', () => {
    for (const v of Object.values(vi)) {
      expect(v).not.toMatch(/bảng điều khiển/i)
      expect(v).not.toMatch(/kho\u00e1/i)
    }
  })

  it('calls the people of an organization members, as its tab does', () => {
    expect(en['admin.organizationUsersSection.users']).toBe(en['admin.org.tab.users'])
    expect(vi['admin.organizationUsersSection.users']).toBe(vi['admin.org.tab.users'])
  })
})
