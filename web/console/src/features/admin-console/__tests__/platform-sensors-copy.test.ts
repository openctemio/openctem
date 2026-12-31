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
