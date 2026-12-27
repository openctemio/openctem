import { describe, expect, it } from 'vitest'

import { zoneName } from '../zone-name'

// A time zone is read by its name, not by its identifier.
describe('zoneName', () => {
  it.each([
    ['Asia/Ho_Chi_Minh', 'en', 'Indochina Time'],
    ['Asia/Ho_Chi_Minh', 'vi', 'Giờ Đông Dương'],
    ['UTC', 'en', 'Coordinated Universal Time'],
  ])('%s in %s', (zone, locale, name) => {
    expect(zoneName(zone, locale)).toBe(name)
  })

  it('keeps the identifier of a zone it does not know', () => {
    expect(zoneName('Nowhere/Town', 'en')).toBe('Nowhere/Town')
  })
})
