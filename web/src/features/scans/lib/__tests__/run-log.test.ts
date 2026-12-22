import { describe, expect, it } from 'vitest'

import {
  defaultLookupSpan,
  formatLogTime,
  fromLocalField,
  leftFrom,
  lookupSpanProblem,
  lookupSubject,
  timeZoneLabel,
  toLocalField,
} from '../run-log'

describe('lookupSubject', () => {
  it.each([
    [' App.Example.com. ', 'app.example.com'],
    ['https://app.example.com:8443/login?token=secret#x', 'app.example.com'],
    ['app.example.com/login', 'app.example.com'],
    ['198.51.100.7', '198.51.100.7'],
    ['198.51.100.7:443', '198.51.100.7'],
    ['2001:db8::7', '2001:db8::7'],
    ['[2001:db8::7]:443', '2001:db8::7'],
  ])('reads %s as %s', (raw, want) => expect(lookupSubject(raw)).toBe(want))

  it.each(['', ' ', 'two words', '198.51.100.0/24', '*.example.com', '10', 'http://'])(
    'refuses %j',
    (raw) => expect(lookupSubject(raw)).toBeNull()
  )
})

describe('the time span', () => {
  it('starts with the last 7 days', () => {
    const { from, to } = defaultLookupSpan(new Date('2026-12-20T08:00:30Z'))
    expect(Date.parse(fromLocalField(to)) - Date.parse(fromLocalField(from))).toBe(7 * 86_400_000)
  })

  it('covers the whole last minute and reads back the same', () => {
    const iso = fromLocalField('2026-12-20T15:04', true)
    expect(new Date(iso).getUTCSeconds()).toBe(59)
    expect(toLocalField(iso)).toBe('2026-12-20T15:04')
  })

  it.each([
    ['', '2026-12-20T00:00:00Z', 'missing'],
    ['2026-12-20T00:00:00Z', '2026-12-19T00:00:00Z', 'order'],
    ['2026-01-01T00:00:00Z', '2026-12-19T00:00:00Z', 'long'],
    ['2026-12-13T00:00:00Z', '2026-12-20T00:00:00Z', null],
  ])('%s to %s: %s', (from, to, want) => expect(lookupSpanProblem(from, to)).toBe(want))

  it('shows seconds on a 24 hour clock, and another year', () => {
    const at = new Date(2026, 11, 20, 15, 1, 2)
    expect(formatLogTime(at.toISOString(), at)).toMatch(/15:01:02/)
    expect(formatLogTime(at.toISOString(), at)).not.toMatch(/2026|PM/)
    expect(formatLogTime(at.toISOString(), new Date(2027, 1, 1))).toMatch(/2026/)
  })

  it('names the time zone with its offset', () => {
    expect(timeZoneLabel('2026-12-20T00:00:00Z', '2026-12-20T00:00:00Z')).toMatch(/UTC|GMT/)
  })
})

describe('leftFrom', () => {
  it('shows only addresses the platform decided', () => {
    expect(leftFrom({ via: 'direct', seen_address: '198.51.100.7', exit_addresses: [] }).text).toBe(
      '198.51.100.7'
    )
    expect(
      leftFrom({ via: 'proxy', exit_addresses: ['203.0.113.5', '203.0.113.6'] }).addresses
    ).toHaveLength(2)
    expect(leftFrom({ via: 'proxy', exit_addresses: [] }).text).toBe('Proxy, address not known')
    expect(leftFrom({ via: 'shared', exit_addresses: [] }).addresses).toEqual([])
    expect(leftFrom({ via: 'unknown', exit_addresses: [] }).text).toBe('')
  })
})
