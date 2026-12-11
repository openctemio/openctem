import { describe, expect, it } from 'vitest'
import { keyDisplayName, plausibleLastUsed } from '../key-display'

describe('api key list display', () => {
  it('names a key that has no name', () => {
    expect(keyDisplayName('', 'Unnamed key')).toBe('Unnamed key')
    expect(keyDisplayName('   ', 'Unnamed key')).toBe('Unnamed key')
    expect(keyDisplayName(undefined, 'Unnamed key')).toBe('Unnamed key')
    expect(keyDisplayName('CI key', 'Unnamed key')).toBe('CI key')
  })

  it('shows a last-used time in the future as unknown', () => {
    const now = Date.parse('2026-12-11T00:00:00Z')
    expect(plausibleLastUsed('2026-12-10T00:00:00Z', now)).toBe('2026-12-10T00:00:00Z')
    expect(plausibleLastUsed('2027-03-11T00:00:00Z', now)).toBeNull()
    expect(plausibleLastUsed('2099-01-01T00:00:00Z', now)).toBeNull()
    expect(plausibleLastUsed(undefined, now)).toBeNull()
    expect(plausibleLastUsed('not a date', now)).toBeNull()
  })
})
