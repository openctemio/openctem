import { describe, expect, it } from 'vitest'
import { translate } from '@/lib/i18n'

import { agoShort, formatBytes, formatDurationShort, keyExpiry, sensorName } from '../format'

const english = (key: string, fallback?: string, vars?: Record<string, string | number>) =>
  translate({}, key, fallback ?? key, vars)

const NOW = new Date('2026-10-02T12:00:00Z').getTime()

describe('formatDurationShort', () => {
  it.each([
    [0, '0s'],
    [40, '40s'],
    [300, '5m'],
    [8040, '2h 14m'],
    [7200, '2h'],
    [3 * 86400 + 4 * 3600, '3d 4h'],
    [86400, '1d'],
    [-5, '0s'],
    [640500 * 3600, '73y 42d'],
  ])('%i -> %s', (s, want) => {
    expect(formatDurationShort(s)).toBe(want)
  })
})

describe('keyExpiry', () => {
  const at = (days: number) => new Date(NOW + days * 86_400_000).toISOString()
  it('buckets the expiry', () => {
    expect(keyExpiry(undefined, NOW)).toEqual({ kind: 'unknown' })
    expect(keyExpiry(null, NOW)).toEqual({ kind: 'never' })
    expect(keyExpiry(at(-1), NOW)).toEqual({ kind: 'expired' })
    expect(keyExpiry(at(6), NOW)).toEqual({ kind: 'soon', days: 6 })
    expect(keyExpiry(at(84), NOW)).toEqual({ kind: 'later', days: 84 })
  })
})

describe('formatBytes', () => {
  it('scales', () => {
    expect(formatBytes(512)).toBe('512 B')
    expect(formatBytes(123456)).toBe('121 KB')
    expect(formatBytes(1.5 * 1024 * 1024)).toBe('1.5 MB')
    expect(formatBytes(8589934592)).toBe('8 GB')
  })
})

describe('sensorName', () => {
  const t = (_k: string, fallback?: string, vars?: Record<string, string | number>) =>
    (fallback ?? '').replace('{id}', String(vars?.id ?? ''))

  it('gives a sensor without a name a label that tells rows apart', () => {
    expect(sensorName({ name: '', api_key_prefix: 'oct_ab12', id: '01a2b3c4d5' }, t)).toBe(
      'Unnamed sensor (oct_ab12)'
    )
    expect(sensorName({ name: '  ', id: '01a2b3c4d5' }, t)).toBe('Unnamed sensor (01a2b3c4)')
    expect(sensorName({ name: 'Lab', id: 'x' }, t)).toBe('Lab')
  })

  it('reads an impossible time as unknown, not as 56 years', () => {
    expect(agoShort('1970-01-01T00:00:00Z', Date.now(), english)).toBe('—')
  })
})
