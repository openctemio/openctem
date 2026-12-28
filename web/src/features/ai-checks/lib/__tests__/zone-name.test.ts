import { describe, expect, it } from 'vitest'

import { zoneName } from '../zone-name'

// A time zone is read as people say it: UTC, or its offset. Never an identifier
// or the browser's long name.
describe('zoneName', () => {
  it.each([
    ['UTC', 'UTC'],
    ['Etc/UTC', 'UTC'],
    ['Asia/Ho_Chi_Minh', 'GMT+7'],
    ['Asia/Kolkata', 'GMT+5:30'],
  ])('%s', (zone, name) => {
    expect(zoneName(zone)).toBe(name)
  })

  it('keeps the identifier of a zone it does not know', () => {
    expect(zoneName('Nowhere/Town')).toBe('Nowhere/Town')
  })
})
