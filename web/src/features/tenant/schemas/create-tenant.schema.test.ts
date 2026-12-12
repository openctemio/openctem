import { describe, expect, it } from 'vitest'

import { createTenantSchema, generateSlug } from './create-tenant.schema'

describe('generateSlug (organization URL from its name)', () => {
  it('keeps the letters of a Vietnamese name', () => {
    expect(generateSlug('Công ty Cổ phần An ninh Mạng và Kiểm thử Xâm nhập Đông Nam Á châu')).toBe(
      'cong-ty-co-phan-an-ninh-mang-va-kiem-thu-xam-nhap'
    )
  })

  it('gives a slug the form accepts', () => {
    for (const name of ['Acme Security', 'Đội Đỏ 2', '  Lab -- one  ', 'Ngân hàng Á Châu']) {
      const slug = generateSlug(name)
      const parsed = createTenantSchema.safeParse({ name, slug })
      expect(parsed.success, `${name} -> ${slug}`).toBe(true)
    }
  })

  it('is at most 50 characters and plain ASCII', () => {
    const slug = generateSlug('x'.repeat(30) + ' ' + 'ý'.repeat(40))
    expect(slug.length).toBeLessThanOrEqual(50)
    expect(slug).toMatch(/^[a-z0-9-]+$/)
  })
})
