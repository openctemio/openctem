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

// A paused sensor is refused every request but its heartbeat, so the console
// must not promise that the work it holds still finishes.
describe.each([
  ['en', en as Record<string, string>],
  ['vi', vi as Record<string, string>],
])('what the console says a pause does (%s)', (_locale, dictionary) => {
  const PROMISES = ['run to the end', 'finish their current jobs', 'chạy đến hết', 'chạy nốt']

  it.each(['admin.sharedFleet.pauseDesc', 'admin.sharedFleet.fleetDesc'])(
    '%s promises no finish',
    (key) => {
      for (const promise of PROMISES) expect(dictionary[key]).not.toContain(promise)
    }
  )
})
