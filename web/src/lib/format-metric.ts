import { appLocale } from '@/lib/app-locale'
import { toKnownDate } from '@/lib/known-date'
/**
 * Number, percentage, duration and time formatting for dashboard figures.
 * Everything is locale-aware (Intl), so "1,234" in English is "1.234" in
 * Vietnamese, and units are written by the platform's own catalogs.
 *
 * - counts: grouped; compact notation from 10 000 up ("12K");
 * - percentages: whole numbers, one decimal below 10 % ("7.5%", "86%"), and
 *   "<1%" or ">99%" next to an end;
 * - durations: the largest sensible unit ("45 min", "17 h", "5.5 d", "73 yrs"),
 *   or two narrow units for cells ("3m 12s");
 * - sizes: bytes in steps of 1024 up to PB ("8 GB");
 * - times: relative ("5 minutes ago"), with the absolute time for hover.
 */

/** Values from this size up are written in compact notation. */
export const COMPACT_FROM = 10_000

function nf(locale: string, opts: Intl.NumberFormatOptions): Intl.NumberFormat {
  try {
    return new Intl.NumberFormat(locale, opts)
  } catch {
    return new Intl.NumberFormat('en', opts)
  }
}

/** A count or plain number. Null and non-finite values are "—". */
export function formatCount(
  value: number | null | undefined,
  locale: string = appLocale()
): string {
  if (value == null || !Number.isFinite(value)) return '—'
  if (Math.abs(value) >= COMPACT_FROM) {
    return nf(locale, { notation: 'compact', maximumFractionDigits: 1 }).format(value)
  }
  const fraction = Number.isInteger(value) ? 0 : 1
  return nf(locale, { maximumFractionDigits: fraction }).format(value)
}

/**
 * A percentage given as 0-100: the one function for every share on a page. One
 * decimal below 10 %, whole numbers above. A share next to an end never reads
 * as the end: under 1 is "<1%", and from 99.5 up to 100 is ">99%", so 21 late
 * findings of 50,000 never stand beside "100%".
 */
export function formatPercent(
  pct: number | null | undefined,
  locale: string = appLocale()
): string {
  if (pct == null || !Number.isFinite(pct)) return '—'
  if (pct > 0 && pct < 1) return `<${formatPercent(1, locale)}`
  if (pct >= 99.5 && pct < 100) return `>${formatPercent(99, locale)}`
  const digits = Math.abs(pct) < 10 && pct !== 0 ? 1 : 0
  return nf(locale, {
    style: 'percent',
    minimumFractionDigits: 0,
    maximumFractionDigits: digits,
  }).format(pct / 100)
}

/** A share limited to 0..1; non-finite values are 0. */
export function clampRate(rate: number): number {
  if (!Number.isFinite(rate)) return rate === Number.POSITIVE_INFINITY ? 1 : 0
  return Math.min(Math.max(rate, 0), 1)
}

/**
 * The share part/total as a fraction in 0..1, or null when total is not
 * positive (no runs yet). Counters that drifted (more successes than runs)
 * never give more than 1.
 */
export function rateOf(part: number, total: number): number | null {
  if (!Number.isFinite(total) || total <= 0 || !Number.isFinite(part)) return null
  return clampRate(part / total)
}

/**
 * A rate given as a fraction in 0..1 (the API's unit for success, detection
 * and prevention rates), written as a percentage through formatPercent. The
 * value is clamped first, so a bad stored value never prints above 100 % or
 * below 0 %. Null and NaN are "—".
 */
export function formatRate(rate: number | null | undefined, locale: string = appLocale()): string {
  if (rate == null || Number.isNaN(rate)) return '—'
  return formatPercent(clampRate(rate) * 100, locale)
}

export type DurationUnit = 'second' | 'minute' | 'hour' | 'day' | 'year'

const HOURS_PER_DAY = 24
const DAYS_PER_YEAR = 365

/** The unit a duration in hours is best written in (minutes up to 1 h, days from 48 h, years from 365 d). */
export function durationUnit(hours: number): DurationUnit {
  const h = Math.abs(hours)
  if (h < 1) return 'minute'
  if (h < 48) return 'hour'
  if (h < DAYS_PER_YEAR * HOURS_PER_DAY) return 'day'
  return 'year'
}

/** What the value of a duration counts. */
export type DurationInput = 'ms' | 's' | 'h'

export interface DurationOptions {
  /** What the value counts; hours when left out. */
  from?: DurationInput
  /**
   * 1 (default): one unit with a decimal below ten ("17 hr", "5.5 days", "73 yrs").
   * 2: the two largest whole units, narrow ("3m 12s", "2h 14m", "73y 42d"), for cells.
   */
  parts?: 1 | 2
  locale?: string
}

const SECONDS_IN: Record<DurationUnit, number> = {
  second: 1,
  minute: 60,
  hour: 3600,
  day: 86_400,
  year: 86_400 * DAYS_PER_YEAR,
}
const LADDER: DurationUnit[] = ['year', 'day', 'hour', 'minute', 'second']

function toSeconds(value: number, from: DurationInput): number {
  return from === 'ms' ? value / 1000 : from === 'h' ? value * 3600 : value
}

function unitText(
  value: number,
  unit: DurationUnit,
  locale: string,
  unitDisplay: 'short' | 'narrow',
  digits: number
): string {
  return nf(locale, { style: 'unit', unit, unitDisplay, maximumFractionDigits: digits }).format(
    value
  )
}

/**
 * A duration, in the reader's locale and its largest sensible unit, up to
 * years, so a far deadline reads "73 yrs", never "640500h". The value is in
 * hours unless `from` says otherwise; the second argument may be the locale
 * (the dashboard form) or the options. Null and non-finite values are "—".
 */
export function formatDuration(
  value: number | null | undefined,
  localeOrOptions: string | DurationOptions = appLocale()
): string {
  const opts: DurationOptions =
    typeof localeOrOptions === 'string' ? { locale: localeOrOptions } : localeOrOptions
  const locale = opts.locale ?? appLocale()
  if (value == null || !Number.isFinite(value)) return '—'
  const from = opts.from ?? 'h'
  const seconds = toSeconds(value, from)
  const sign = seconds < 0 ? '-' : ''
  const abs = Math.abs(seconds)

  if (opts.parts === 2) {
    const whole = Math.floor(abs)
    const i = LADDER.findIndex((u) => whole >= SECONDS_IN[u])
    if (i < 0) return sign + unitText(0, 'second', locale, 'narrow', 0)
    const big = LADDER[i]
    const n = Math.floor(whole / SECONDS_IN[big])
    const text = [unitText(n, big, locale, 'narrow', 0)]
    const small = LADDER[i + 1]
    if (small) {
      const m = Math.floor((whole - n * SECONDS_IN[big]) / SECONDS_IN[small])
      if (m > 0) text.push(unitText(m, small, locale, 'narrow', 0))
    }
    return sign + text.join(' ')
  }

  const hours = abs / 3600
  const unit: DurationUnit = from !== 'h' && abs < 60 ? 'second' : durationUnit(hours)
  const n = abs / SECONDS_IN[unit]
  const digits = unit === 'minute' || unit === 'second' ? 0 : n < 10 ? 1 : 0
  return sign + unitText(n, unit, locale, 'short', digits)
}

const BYTE_UNITS = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'] as const

/**
 * A size in bytes, in steps of 1024 up to PB, the number in the reader's
 * locale: "512 B", "12.3 KB", "8 GB" ("8 GB" / "12,3 KB" in Vietnamese).
 * One decimal below ten, whole numbers above. Negative, null and non-finite
 * values are "—".
 */
export function formatBytes(
  bytes: number | null | undefined,
  locale: string = appLocale()
): string {
  if (bytes == null || !Number.isFinite(bytes) || bytes < 0) return '—'
  let v = bytes
  let i = 0
  while (v >= 1024 && i < BYTE_UNITS.length - 1) {
    v /= 1024
    i++
  }
  const digits = i === 0 ? 0 : v < 10 ? 1 : 0
  // Round first so 1023.96 KB is written "1 MB", not "1,024 KB".
  const rounded = Number(v.toFixed(digits))
  if (rounded >= 1024 && i < BYTE_UNITS.length - 1) {
    v = rounded / 1024
    i++
  }
  return `${nf(locale, { maximumFractionDigits: i === 0 ? 0 : v < 10 ? 1 : 0 }).format(v)} ${BYTE_UNITS[i]}`
}

export type MetricUnit = 'count' | 'percent' | 'hours'

/** Formats a value by its unit. */
export function formatMetric(
  value: number | null | undefined,
  unit: MetricUnit,
  locale: string = appLocale()
): string {
  if (unit === 'percent') return formatPercent(value, locale)
  if (unit === 'hours') return formatDuration(value, locale)
  return formatCount(value, locale)
}

/**
 * A change between two values, always signed and in the value's unit
 * ("+12", "−3 pts", "−1.2 d"). Percent deltas are in percentage points.
 */
export function formatDelta(delta: number, unit: MetricUnit, locale: string = appLocale()): string {
  if (!Number.isFinite(delta)) return '—'
  const abs = Math.abs(delta)
  let body: string
  if (unit === 'percent') {
    body = nf(locale, { maximumFractionDigits: abs < 10 && abs !== 0 ? 1 : 0 }).format(abs)
  } else if (unit === 'hours') {
    body = formatDuration(abs, locale)
  } else {
    body = formatCount(abs, locale)
  }
  if (delta === 0) return body
  return (delta > 0 ? '+' : '−') + body
}

const RELATIVE_STEPS: Array<[Intl.RelativeTimeFormatUnit, number]> = [
  ['second', 60],
  ['minute', 60],
  ['hour', 24],
  ['day', 30],
  ['month', 12],
  ['year', Number.POSITIVE_INFINITY],
]

/**
 * One relative time in lower case, so it reads inside a sentence. The language
 * data capitalises some Vietnamese words ("Ngày kia") and not others.
 */
export function relativeText(
  rtf: Intl.RelativeTimeFormat,
  value: number,
  unit: Intl.RelativeTimeFormatUnit
): string {
  const text = rtf.format(value, unit)
  return text.charAt(0).toLocaleLowerCase() + text.slice(1)
}

/** "5 minutes ago" / "in 2 hours", in the locale. Invalid dates are "—". */
export function formatRelativeTime(
  date: string | Date | null | undefined,
  locale: string = appLocale(),
  now: Date = new Date(),
  /** `short` or `narrow` ("5m ago") for one-line meta text on narrow screens. */
  style: Intl.RelativeTimeFormatStyle = 'long'
): string {
  const d = toKnownDate(date)
  if (!d) return '—'
  let value = (d.getTime() - now.getTime()) / 1000
  let rtf: Intl.RelativeTimeFormat
  try {
    rtf = new Intl.RelativeTimeFormat(locale, { numeric: 'auto', style })
  } catch {
    rtf = new Intl.RelativeTimeFormat('en', { numeric: 'auto', style })
  }
  for (const [unit, size] of RELATIVE_STEPS) {
    if (Math.abs(value) < size) return relativeText(rtf, Math.round(value), unit)
    value /= size
  }
  return relativeText(rtf, Math.round(value), 'year')
}

/**
 * When something already happened ("5 minutes ago"): computed, updated,
 * created, last seen. A time ahead of this clock (a server or browser clock
 * that ran ahead) reads as "now", never "in 3 hours". Use formatRelativeTime
 * for times that may lie ahead (next refresh, due dates).
 */
export function formatTimeAgo(
  date: string | Date | null | undefined,
  locale: string = appLocale(),
  now: Date = new Date(),
  style: Intl.RelativeTimeFormatStyle = 'long'
): string {
  const d = toKnownDate(date)
  if (!d) return '—'
  return formatRelativeTime(d.getTime() > now.getTime() ? now : d, locale, now, style)
}

/** A calendar date ("23 Oct 2026" / "23 thg 10, 2026") in the locale. Invalid dates are "—". */
export function formatCalendarDate(
  date: string | Date | null | undefined,
  locale: string = appLocale(),
  timeZone?: string
): string {
  const d = toKnownDate(date)
  if (!d) return '—'
  try {
    return new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeZone }).format(d)
  } catch {
    return new Intl.DateTimeFormat('en', { dateStyle: 'medium', timeZone }).format(d)
  }
}

/** The absolute date and time, for hover text next to a relative time. */
export function formatAbsoluteTime(
  date: string | Date | null | undefined,
  locale: string = appLocale()
): string {
  const d = toKnownDate(date)
  if (!d) return ''
  try {
    return new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'short' }).format(d)
  } catch {
    return d.toISOString()
  }
}

/** Age in milliseconds of an "as of" time; null when unknown. */
export function ageMs(
  asOf: string | Date | null | undefined,
  now: Date = new Date()
): number | null {
  const d = toKnownDate(asOf)
  if (!d) return null
  return now.getTime() - d.getTime()
}

/** A bucket start (ISO date) as a short label: "Oct 5" for days and weeks, "Oct 2026" for months. */
export function formatBucket(
  value: string,
  bucket: 'day' | 'week' | 'month',
  locale: string = appLocale()
): string {
  const d = new Date(value)
  if (Number.isNaN(d.getTime())) return value
  const opts: Intl.DateTimeFormatOptions =
    bucket === 'month'
      ? { month: 'short', year: 'numeric', timeZone: 'UTC' }
      : { month: 'short', day: 'numeric', timeZone: 'UTC' }
  try {
    return new Intl.DateTimeFormat(locale, opts).format(d)
  } catch {
    return new Intl.DateTimeFormat('en', opts).format(d)
  }
}

const DAY_MS = 24 * 60 * 60 * 1000

/**
 * The span a time-series bucket covers, from its start (an ISO date, UTC):
 * a week is its seven days as one locale range ("Oct 20 – 26", "20–26 Oct"),
 * a day is its weekday and date, a month is its name and year. Callers word
 * it ("Week of {range}"); `kind` says which form was produced.
 */
export function formatBucketRange(
  value: string,
  bucket: 'day' | 'week' | 'month',
  locale: string = appLocale()
): { kind: 'day' | 'week' | 'month'; text: string } {
  const d = new Date(value)
  if (Number.isNaN(d.getTime())) return { kind: bucket, text: value }
  const fmt = (opts: Intl.DateTimeFormatOptions) => {
    try {
      return new Intl.DateTimeFormat(locale, { ...opts, timeZone: 'UTC' })
    } catch {
      return new Intl.DateTimeFormat('en', { ...opts, timeZone: 'UTC' })
    }
  }
  if (bucket === 'month') {
    return { kind: 'month', text: fmt({ month: 'long', year: 'numeric' }).format(d) }
  }
  if (bucket === 'day') {
    return {
      kind: 'day',
      text: fmt({ weekday: 'short', month: 'short', day: 'numeric', year: 'numeric' }).format(d),
    }
  }
  const end = new Date(d.getTime() + 6 * DAY_MS)
  return { kind: 'week', text: fmt({ month: 'short', day: 'numeric' }).formatRange(d, end) }
}
