import { describe, expect, it } from 'vitest'
import {
  clampRate,
  durationUnit,
  formatBucket,
  formatBytes,
  formatCalendarDate,
  formatCount,
  formatDelta,
  formatDuration,
  formatPercent,
  formatRate,
  formatRelativeTime,
  relativeText,
  formatTimeAgo,
  rateOf,
} from './format-metric'

describe('format-metric', () => {
  it('groups counts and switches to compact notation from 10 000', () => {
    expect(formatCount(1748, 'en')).toBe('1,748')
    expect(formatCount(1748, 'vi')).toBe('1.748')
    expect(formatCount(12_400, 'en')).toBe('12.4K')
    expect(formatCount(null)).toBe('—')
    expect(formatCount(Number.NaN)).toBe('—')
  })

  it('writes percentages with one decimal below 10 % and whole numbers above', () => {
    expect(formatPercent(86.4, 'en')).toBe('86%')
    expect(formatPercent(7.46, 'en')).toBe('7.5%')
    expect(formatPercent(0, 'en')).toBe('0%')
    expect(formatPercent(null)).toBe('—')
  })

  it('never rounds a share to an end it has not reached', () => {
    // 21 late findings of 50,000 are not "100% within SLA".
    expect(formatPercent(99.96, 'en')).toBe('>99%')
    expect(formatPercent(99.5, 'en')).toBe('>99%')
    expect(formatPercent(99.4, 'en')).toBe('99%')
    expect(formatPercent(100, 'en')).toBe('100%')
    expect(formatPercent(0.2, 'en')).toBe('<1%')
    expect(formatPercent(1, 'en')).toBe('1%')
    expect(formatRate(0.9996, 'vi')).toBe('>99%')
    expect(formatRate(1, 'vi')).toBe('100%')
  })

  it('writes durations in the largest sensible unit', () => {
    expect(durationUnit(0.5)).toBe('minute')
    expect(durationUnit(17)).toBe('hour')
    expect(durationUnit(132)).toBe('day')
    expect(formatDuration(0.5, 'en')).toBe('30 min')
    expect(formatDuration(17, 'en')).toBe('17 hr')
    expect(formatDuration(132, 'en')).toBe('5.5 days')
    expect(formatDuration(null)).toBe('—')
  })

  it('writes counts at the edges', () => {
    for (const [n, en, vi] of [
      [0, '0', '0'],
      [1, '1', '1'],
      [999, '999', '999'],
      [1000, '1,000', '1.000'],
    ] as const) {
      expect(formatCount(n, 'en')).toBe(en)
      expect(formatCount(n, 'vi')).toBe(vi)
    }
    expect(formatCount(2147483647, 'en')).toBe('2.1B')
  })

  it('writes sizes up to TB and PB, never "8589934592.0 MB"', () => {
    expect(formatBytes(0, 'en')).toBe('0 B')
    expect(formatBytes(1, 'en')).toBe('1 B')
    expect(formatBytes(999, 'en')).toBe('999 B')
    expect(formatBytes(1000, 'en')).toBe('1,000 B')
    expect(formatBytes(1023.6, 'en')).toBe('1 KB')
    expect(formatBytes(1536, 'en')).toBe('1.5 KB')
    expect(formatBytes(1536, 'vi')).toBe('1,5 KB')
    expect(formatBytes(1024 * 1024 - 1, 'en')).toBe('1 MB')
    expect(formatBytes(2147483647, 'en')).toBe('2 GB')
    expect(formatBytes(8589934592, 'en')).toBe('8 GB')
    expect(formatBytes(8589934592 * 1024 * 1024, 'en')).toBe('8 PB')
    expect(formatBytes(5 * 1024 ** 4, 'en')).toBe('5 TB')
    expect(formatBytes(-1)).toBe('—')
    expect(formatBytes(null)).toBe('—')
    expect(formatBytes(Number.NaN)).toBe('—')
  })

  it('writes long durations in days and years, never "640500h 15m"', () => {
    expect(durationUnit(640500)).toBe('year')
    expect(formatDuration(640500, 'en')).toBe('73 yrs')
    expect(formatDuration(640500.25, { from: 'h', parts: 2, locale: 'en' })).toBe('73y 42d')
    expect(formatDuration(24 * 400, 'en')).toBe('1.1 yrs')
    expect(formatDuration(24 * 364, 'en')).toBe('364 days')
  })

  it('writes cell durations as the two largest units', () => {
    const cell = (ms: number, locale = 'en') => formatDuration(ms, { from: 'ms', parts: 2, locale })
    expect(cell(0)).toBe('0s')
    expect(cell(999)).toBe('0s')
    expect(cell(1000)).toBe('1s')
    expect(cell(192_000)).toBe('3m 12s')
    expect(cell(3_600_000)).toBe('1h')
    expect(cell(8_040_000)).toBe('2h 14m')
    expect(cell(3 * 86_400_000 + 4 * 3_600_000)).toBe('3d 4h')
    expect(cell(2147483647)).toBe('24d 20h')
    expect(cell(192_000, 'vi')).not.toMatch(/\d{4}/)
    expect(formatDuration(45, { from: 's', locale: 'en' })).toBe('45 sec')
    expect(formatDuration(3600, { from: 's', locale: 'en' })).toBe('1 hr')
    expect(formatDuration(null, { from: 'ms', parts: 2 })).toBe('—')
  })

  it('signs deltas and keeps the unit', () => {
    expect(formatDelta(12, 'count', 'en')).toBe('+12')
    expect(formatDelta(-3, 'percent', 'en')).toBe('−3')
    expect(formatDelta(0, 'count', 'en')).toBe('0')
    expect(formatDelta(-28.8, 'hours', 'en')).toBe('−29 hr')
    expect(formatDelta(-72, 'hours', 'en')).toBe('−3 days')
  })

  it('writes relative times in the locale', () => {
    const now = new Date('2026-10-21T10:00:00Z')
    expect(formatRelativeTime('2026-10-21T09:55:00Z', 'en', now)).toBe('5 minutes ago')
    expect(formatRelativeTime('2026-10-21T08:00:00Z', 'en', now)).toBe('2 hours ago')
    expect(formatRelativeTime('not a date', 'en', now)).toBe('—')
  })

  // The language data writes some of these words with a capital in Vietnamese
  // ("Ngày kia"), which is wrong after "hạn" and beside "5 phút trước".
  it.each([
    ['vi', ['hôm kia', 'hôm qua', 'hôm nay', 'ngày mai', 'ngày kia']],
    ['en', ['2 days ago', 'yesterday', 'today', 'tomorrow', 'in 2 days']],
  ])('writes the day words in lower case: %s', (locale, words) => {
    const now = new Date('2026-10-21T10:00:00Z')
    const at = (days: number) => new Date(now.getTime() + days * 86_400_000)
    for (const style of ['long', 'short'] as const) {
      const got = [-2, -1, 1, 2].map((d) => formatRelativeTime(at(d), locale, now, style))
      expect(got).toEqual(words.filter((_, i) => i !== 2))
    }
    expect(relativeText(new Intl.RelativeTimeFormat(locale, { numeric: 'auto' }), 0, 'day')).toBe(
      words[2]
    )
  })

  it('never puts a past event in the future', () => {
    const now = new Date('2026-12-03T11:39:00Z')
    // A stamp 2h17m ahead (a server clock that ran ahead) reads as now.
    expect(formatTimeAgo('2026-12-03T13:56:00Z', 'en', now)).toBe('now')
    expect(formatTimeAgo('2026-12-03T13:56:00Z', 'vi', now)).toBe(formatTimeAgo(now, 'vi', now))
    expect(formatTimeAgo('2026-12-03T11:34:00Z', 'en', now)).toBe('5 minutes ago')
    expect(formatTimeAgo('2026-12-03T11:34:00Z', 'en', now, 'narrow')).toBe('5m ago')
    expect(formatTimeAgo('not a date', 'en', now)).toBe('—')
    expect(formatTimeAgo(null, 'en', now)).toBe('—')
  })

  it('labels buckets in UTC', () => {
    expect(formatBucket('2026-10-05', 'day', 'en')).toBe('Oct 5')
    expect(formatBucket('2026-10-01', 'month', 'en')).toBe('Oct 2026')
  })
})

describe('formatCalendarDate', () => {
  it('formats a date in the locale, not the browser default', () => {
    const iso = '2026-10-23T10:00:00Z'
    expect(formatCalendarDate(iso, 'en')).toMatch(/Oct/)
    expect(formatCalendarDate(iso, 'vi')).not.toMatch(/Oct/)
    expect(formatCalendarDate(iso, 'vi')).toMatch(/2026/)
  })

  it('shows a dash for a missing or invalid date', () => {
    expect(formatCalendarDate(undefined)).toBe('—')
    expect(formatCalendarDate('not a date')).toBe('—')
  })
})

describe('rates (fractions in 0..1)', () => {
  it('never prints a rate above 100 % or below 0 %', () => {
    // Values seen on review data: a rate stored as a percentage, counters that drifted.
    expect(formatRate(1.7, 'en')).toBe('100%')
    expect(formatRate(170, 'en')).toBe('100%')
    expect(formatRate(-0.2, 'en')).toBe('0%')
    expect(formatRate(Number.POSITIVE_INFINITY, 'en')).toBe('100%')
    expect(formatRate(rateOf(171, 100), 'en')).toBe('100%')
  })

  it('writes an in-range rate as a percentage', () => {
    expect(formatRate(0.5, 'en')).toBe('50%')
    expect(formatRate(0.075, 'en')).toBe('7.5%')
    expect(formatRate(0, 'en')).toBe('0%')
    expect(formatRate(1, 'en')).toBe('100%')
  })

  it('shows a dash when there is no rate', () => {
    expect(formatRate(null, 'en')).toBe('—')
    expect(formatRate(undefined, 'en')).toBe('—')
    expect(formatRate(Number.NaN, 'en')).toBe('—')
  })

  it('derives a rate from counts, null before any run', () => {
    expect(rateOf(3, 4)).toBe(0.75)
    expect(rateOf(0, 0)).toBeNull()
    expect(rateOf(5, -1)).toBeNull()
    expect(rateOf(-1, 4)).toBe(0)
  })

  it('clamps to 0..1', () => {
    expect(clampRate(2)).toBe(1)
    expect(clampRate(-1)).toBe(0)
    expect(clampRate(Number.NaN)).toBe(0)
    expect(clampRate(0.3)).toBe(0.3)
  })
})
