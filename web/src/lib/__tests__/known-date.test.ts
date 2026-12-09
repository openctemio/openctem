/**
 * Every shared date formatter treats a zero (0001-01-01) or epoch (1970) time
 * as "no date": the value a Go zero time.Time or an unset column turns into.
 */
import { describe, expect, it } from 'vitest'
import { toKnownDate } from '@/lib/known-date'
import { formatDate, formatDateTime, formatTime } from '@/lib/app-locale'
import { formatDateSafe, formatLocalized, formatRelative } from '@/lib/format-date'
import {
  ageMs,
  formatAbsoluteTime,
  formatCalendarDate,
  formatRelativeTime,
  formatTimeAgo,
} from '@/lib/format-metric'

const ZERO = [
  '0001-01-01T00:00:00Z',
  '1970-01-01T00:00:00Z',
  '1970-01-01T00:00:01Z',
  0,
  new Date(0),
]

describe('toKnownDate', () => {
  it.each(ZERO)('%s is not a known date', (v) => {
    expect(toKnownDate(v)).toBeNull()
  })

  it.each([null, undefined, '', 'not a date'])('%s is not a known date', (v) => {
    expect(toKnownDate(v)).toBeNull()
  })

  it('keeps a real time', () => {
    expect(toKnownDate('2026-12-09T10:00:00Z')?.toISOString()).toBe('2026-12-09T10:00:00.000Z')
    expect(toKnownDate('1999-01-01')).not.toBeNull()
  })
})

describe('shared formatters on zero and epoch times', () => {
  it.each(ZERO)('%s formats as the empty value', (v) => {
    expect(formatRelativeTime(v as string | Date)).toBe('—')
    expect(formatTimeAgo(v as string | Date)).toBe('—')
    expect(formatCalendarDate(v as string | Date)).toBe('—')
    expect(formatAbsoluteTime(v as string | Date)).toBe('')
    expect(ageMs(v as string | Date)).toBeNull()
    expect(formatRelative(v)).toBe('—')
    expect(formatLocalized(v, 'en')).toBe('—')
    expect(formatDateSafe(v)).toBe('—')
    expect(formatDate(v)).toBe('—')
    expect(formatDateTime(v)).toBe('—')
    expect(formatTime(v)).toBe('—')
  })
})
