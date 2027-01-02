import { describe, expect, it } from 'vitest'

import en from '@/lib/i18n/dictionaries/en/admin.json'
import vi from '@/lib/i18n/dictionaries/vi/admin.json'

// The explanatory lines of the platform sensors page sit under full-width
// blocks. A sentence longer than the reading measure (40rem) wraps halfway
// across the page, so each one is short enough to stay on one line.
const LINES = [
  'admin.sharedFleet.fleetDesc',
  'admin.sharedFleet.relayHint',
  'admin.instanceZones.desc',
  'admin.instanceZones.signedHint',
] as const

describe.each([
  ['en', en as Record<string, string>],
  ['vi', vi as Record<string, string>],
])('the platform sensors lines (%s)', (_locale, dictionary) => {
  it.each(LINES)('%s fits one line', (key) => {
    expect(dictionary[key]?.length ?? 0).toBeGreaterThan(0)
    expect(dictionary[key].length).toBeLessThanOrEqual(85)
  })
})

// A pause takes no new job and lets the ones the sensor holds finish, so the
// console says that, and not that the sensor stops at once.
describe.each([
  ['en', en as Record<string, string>, 'running jobs finish', 'at once'],
  ['vi', vi as Record<string, string>, 'chạy nốt', 'dừng ngay'],
])('what the console says a pause does (%s)', (_locale, dictionary, finish, stops) => {
  it.each(['admin.sharedFleet.pauseDesc', 'admin.sharedFleet.fleetDesc'])(
    '%s says running jobs finish',
    (key) => {
      expect(dictionary[key]).toContain(finish)
      expect(dictionary[key]).not.toContain(stops)
      expect(dictionary[key]).not.toContain('ngừng ngay')
    }
  )
})
