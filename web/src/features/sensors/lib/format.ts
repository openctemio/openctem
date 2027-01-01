import { formatDateTime } from '@/lib/app-locale'
import { formatNumber } from '@/lib/app-locale'
import { formatBytes, formatDuration } from '@/lib/format-metric'
/** The translate function of useTranslation(), for helpers that build display text. */
export type Tr = (key: string, fallback?: string, vars?: Record<string, string | number>) => string

/**
 * The name to show for a sensor: its name, or "Unnamed sensor" with the start of
 * its key or id so one row can still be told from another.
 */
export function sensorName(
  sensor: { name?: string | null; api_key_prefix?: string | null; id: string },
  t: Tr
): string {
  const name = sensor.name?.trim()
  if (name) return name
  const short = sensor.api_key_prefix || sensor.id.slice(0, 8)
  return t('sensors.cells.unnamed', 'Unnamed sensor ({id})', { id: short })
}

/** "40s", "5m", "2h 14m", "3d 4h", "2y 10d": a short duration for table cells. */
export function formatDurationShort(totalSeconds: number): string {
  return formatDuration(Math.max(0, Math.floor(totalSeconds)), { from: 's', parts: 2 })
}

export type KeyExpiry =
  | { kind: 'unknown' }
  | { kind: 'never' }
  | { kind: 'expired' }
  | { kind: 'soon'; days: number }
  | { kind: 'later'; days: number }

/** The API key's expiry, bucketed: "soon" is within 7 days (the API's warning). */
export function keyExpiry(expiresAt: string | null | undefined, now: number): KeyExpiry {
  if (expiresAt === undefined) return { kind: 'unknown' } // an API without the field
  if (expiresAt === null) return { kind: 'never' }
  const t = new Date(expiresAt).getTime()
  if (Number.isNaN(t)) return { kind: 'unknown' }
  const left = t - now
  if (left <= 0) return { kind: 'expired' }
  const days = Math.ceil(left / 86_400_000)
  return left <= 7 * 86_400_000 ? { kind: 'soon', days } : { kind: 'later', days }
}

/** Bytes as "512 B", "12.3 KB", "1.2 MB", up to PB: the shared formatter. */
export { formatBytes }

/** "5m ago", "just now"; "—" for an unreadable time. */
export function agoShort(iso: string, now: number, tr: Tr): string {
  const at = new Date(iso).getTime()
  // A time before the product existed is bad data, not a long age.
  if (Number.isNaN(at) || at < Date.UTC(2000, 0, 1)) return '—'
  if (at >= now - 1000) return tr('sensors.time.justNow', 'just now')
  const duration = formatDurationShort((now - at) / 1000)
  return tr('sensors.time.ago', '{duration} ago', { duration })
}

/** The local date and time of an RFC 3339 time, for a tooltip. */
export function exactTime(iso: string | null | undefined): string | undefined {
  if (!iso) return undefined
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? undefined : formatDateTime(d)
}

/** "2 days", "3 hours", "5 minutes": how long, in whole words. */
export function ageWords(iso: string, now: number): string {
  const seconds = Math.max(0, (now - new Date(iso).getTime()) / 1000)
  const [value, unit] =
    seconds >= 86_400
      ? [seconds / 86_400, 'day']
      : seconds >= 3600
        ? [seconds / 3600, 'hour']
        : [Math.max(1, seconds / 60), 'minute']
  return formatNumber(Math.floor(value), { style: 'unit', unit, unitDisplay: 'long' })
}
