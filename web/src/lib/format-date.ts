import { format, formatDistanceToNow, type Locale } from 'date-fns'
import { enUS, vi } from 'date-fns/locale'
import { appLocale } from '@/lib/app-locale'
import { toKnownDate } from '@/lib/known-date'

const DATE_FNS_LOCALES = { en: enUS, vi } as const

/** date-fns locale for the console language ("5 phút trước"); English otherwise. */
export function dateFnsLocaleFor(locale?: string): Locale {
  const base = (locale ?? appLocale()).toLowerCase().split('-')[0] as keyof typeof DATE_FNS_LOCALES
  return DATE_FNS_LOCALES[base] ?? enUS
}

/**
 * Safe date helpers.
 *
 * date-fns `format` / `formatDistanceToNow` THROW `RangeError: Invalid time
 * value` when given an Invalid Date (e.g. `new Date(undefined)` from a missing
 * API timestamp). A bare `formatDistanceToNow(new Date(maybeMissing))` therefore
 * crashes the whole subtree. These wrappers coerce the input and return a
 * fallback string instead of throwing.
 */

// Missing, invalid, zero (0001-01-01) and epoch (1970) times are "no date".
const toDate = toKnownDate

/**
 * Relative time ("3 days ago"), safe against missing/invalid input. Pass the
 * app locale (`useTranslation().locale`) to localize it; English by default.
 */
export function formatRelative(
  value: string | number | Date | null | undefined,
  fallback = '—',
  locale?: string
): string {
  const d = toDate(value)
  if (!d) return fallback
  try {
    return formatDistanceToNow(d, { addSuffix: true, locale: dateFnsLocaleFor(locale) })
  } catch {
    return fallback
  }
}

/** How far ahead of this clock a past time may read before it is not believed. */
const FUTURE_TOLERANCE_MS = 5 * 60 * 1000

/**
 * "3 hours ago" for a time something happened. Such a time cannot lie in the
 * future: one that does (a wrong clock, bad data) is not stated as a fact
 * ("in about 73 years"), the function answers null and the caller leaves the
 * time out. A few minutes ahead is clock drift and reads as now.
 */
export function formatRelativePast(
  value: string | number | Date | null | undefined,
  locale?: string
): string | null {
  const d = toDate(value)
  if (!d) return null
  const ahead = d.getTime() - Date.now()
  if (ahead > FUTURE_TOLERANCE_MS) return null
  try {
    return formatDistanceToNow(ahead > 0 ? new Date() : d, {
      addSuffix: true,
      locale: dateFnsLocaleFor(locale),
    })
  } catch {
    return null
  }
}

/**
 * A date (or, with `time`, a date and time) in the console language, safe
 * against missing/invalid input. `locale` is the i18n locale from
 * `useTranslation()`; the browser's own language is not used.
 */
export function formatLocalized(
  value: string | number | Date | null | undefined,
  locale: string,
  opts: { time?: boolean; fallback?: string } = {}
): string {
  const d = toDate(value)
  if (!d) return opts.fallback ?? '—'
  try {
    return d.toLocaleString(locale, {
      dateStyle: 'medium',
      ...(opts.time ? { timeStyle: 'short' } : {}),
    })
  } catch {
    return d.toISOString()
  }
}

/** Absolute date format, safe against missing/invalid input. Default: "PP". */
export function formatDateSafe(
  value: string | number | Date | null | undefined,
  fmt = 'PP',
  fallback = '—'
): string {
  const d = toDate(value)
  if (!d) return fallback
  try {
    return format(d, fmt, { locale: dateFnsLocaleFor() })
  } catch {
    return fallback
  }
}
