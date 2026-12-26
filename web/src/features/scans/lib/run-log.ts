/**
 * A scan's run log on screen: times to the second in the viewer's time zone
 * (they get compared with somebody else's firewall log), and the values of
 * the "Was this us?" lookup. Spec: server/docs/architecture/scan-run-log.md.
 */

import { formatDateTime } from '@/lib/app-locale'
import type { RunLogTask } from '@/lib/api/generated'
import {
  instantToZonedWallTime,
  offsetAt,
  viewerTimeZone,
  zonedWallTimeToInstant,
} from './zoned-time'
import { enTranslate, type Translate } from './translate'

/** The API's own bounds (server/internal/app/runlog). */
export const LOOKUP_DEFAULT_DAYS = 7
export const LOOKUP_MAX_DAYS = 90
const DAY_MS = 24 * 60 * 60 * 1000

/**
 * "Dec 20, 15:01:02" in the viewer's time zone: 24 hours, as logs write it,
 * and the year only when it is not this one.
 */
export function formatLogTime(value: string, now: Date = new Date()): string {
  return formatDateTime(value, {
    ...(new Date(value).getFullYear() === now.getFullYear() ? {} : { year: 'numeric' }),
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23',
  })
}

/** "UTC+7", "UTC+5:30", "UTC". */
function utcOffset(at: Date, timeZone: string): string {
  const minutes = Math.round(offsetAt(at, timeZone) / 60_000)
  if (minutes === 0) return 'UTC'
  const abs = Math.abs(minutes)
  const rest = abs % 60
  return `UTC${minutes < 0 ? '-' : '+'}${Math.floor(abs / 60)}${rest ? `:${String(rest).padStart(2, '0')}` : ''}`
}

/**
 * The viewer's time zone by name and offset ("Asia/Ho_Chi_Minh, UTC+7"). A
 * time span over a clock change names both offsets.
 */
export function timeZoneLabel(from?: string | null, to?: string | null): string {
  const zone = viewerTimeZone()
  // Browsers still report the old name of this one zone.
  const name = zone === 'Asia/Saigon' ? 'Asia/Ho_Chi_Minh' : zone
  const dates = [from, to].map((v) => (v ? new Date(v) : null)).filter((d) => !!d && !isNaN(+d))
  const offsets = new Set((dates.length ? dates : [new Date()]).map((d) => utcOffset(d!, zone)))
  return [name, ...offsets].filter((x, i, all) => x && all.indexOf(x) === i).join(', ')
}

/** The value of a datetime-local field for an instant, in the viewer's time zone. */
export function toLocalField(iso: string): string {
  const wall = instantToZonedWallTime(iso, viewerTimeZone())
  return wall ? `${wall.date}T${wall.time}` : ''
}

/** The instant of a datetime-local value; the end of its minute for the end of a span. */
export function fromLocalField(value: string, end = false): string {
  const [date = '', time = ''] = value.split('T')
  const at = zonedWallTimeToInstant({ date, time: time.slice(0, 5) }, viewerTimeZone())
  if (!at) return ''
  return new Date(at.getTime() + (end ? 59_999 : 0)).toISOString()
}

/** The span a lookup starts with: the last 7 days. */
export function defaultLookupSpan(now: Date = new Date()): { from: string; to: string } {
  return {
    from: toLocalField(new Date(now.getTime() - LOOKUP_DEFAULT_DAYS * DAY_MS).toISOString()),
    to: toLocalField(now.toISOString()),
  }
}

/** Why a span cannot be looked up, or null. */
export function lookupSpanProblem(from: string, to: string): 'missing' | 'order' | 'long' | null {
  if (!from || !to) return 'missing'
  const ms = Date.parse(to) - Date.parse(from)
  if (!(ms > 0)) return 'order'
  return ms > LOOKUP_MAX_DAYS * DAY_MS ? 'long' : null
}

const HOST = /^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$/

/**
 * The host or address in what was typed or pasted from a log: a URL loses
 * its path and query (they can hold secrets and are never sent), an address
 * its port. Null when there is no single host or address in it.
 */
export function lookupSubject(raw: string): string | null {
  let s = raw.trim().toLowerCase()
  if (!s || /\s/.test(s)) return null
  if (/^[0-9a-f:.]*:[0-9a-f:.]*:[0-9a-f:.]*$/.test(s)) return s // an IPv6 address
  try {
    s = new URL(/^[a-z][a-z0-9+.-]*:\/\//.test(s) ? s.replace(/^[^:]+/, 'http') : `http://${s}`)
      .hostname
  } catch {
    return null
  }
  // new URL reads "10" as 0.0.0.10 and "198.51.100.0/24" as its first address.
  if (/\/\d{1,3}$/.test(raw.trim()) || /^\d+$/.test(raw.trim())) return null
  s = s.replace(/^\[|\]$/g, '').replace(/\.$/, '')
  return s.includes(':') || HOST.test(s) ? s : null
}

/** Where a task's traffic left from: addresses, else why there is none. */
export function leftFrom(
  task: Pick<RunLogTask, 'via' | 'seen_address' | 'exit_addresses'>,
  t: Translate = enTranslate
): { addresses: string[]; text: string } {
  const addresses =
    task.via === 'direct'
      ? [task.seen_address ?? ''].filter(Boolean)
      : task.via === 'proxy'
        ? (task.exit_addresses ?? [])
        : []
  if (addresses.length > 0) return { addresses, text: addresses.join(', ') }
  if (task.via === 'shared') return { addresses, text: t('scans.runLog.fromShared') }
  if (task.via === 'proxy') return { addresses, text: t('scans.runLog.fromProxy') }
  return { addresses, text: '' }
}

/** How often a lookup is asked again by itself while others run. */
const LOOKUP_RETRIES = 3

/**
 * The server runs only a few lookups at one time. For its refusal of one more:
 * the milliseconds to wait; null for any other error.
 */
export function lookupsRunningWait(error: unknown): number | null {
  const e = error as { statusCode?: unknown; details?: Record<string, unknown> } | undefined
  if (e?.statusCode !== 429 || e.details?.reason !== 'lookups_running') return null
  const seconds = Number(e.details.retry_after_seconds)
  return Math.min(Math.max(seconds || 5, 1), 30) * 1000
}

/**
 * Asks, and asks again when the server is busy with other lookups, as long as
 * the answer is still wanted. Any other error is thrown at once.
 */
export async function askWhileLookupsRun<T>(
  ask: () => Promise<T>,
  wanted: () => boolean
): Promise<T> {
  for (let tries = 0; ; tries++) {
    try {
      return await ask()
    } catch (error) {
      const wait = lookupsRunningWait(error)
      if (wait === null || tries === LOOKUP_RETRIES) throw error
      await new Promise((resolve) => setTimeout(resolve, wait))
      if (!wanted()) throw error
    }
  }
}
