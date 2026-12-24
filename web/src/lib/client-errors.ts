/**
 * Client error reporting for operator alerting.
 *
 * When the console hits an error (a code chunk that fails to load after a
 * deploy, a render error caught by an error boundary, an uncaught error or
 * rejection) it tells the API fixed values only: the error KIND, the error
 * CLASS from a fixed list, the ROUTE TEMPLATE of the page (/findings/[id],
 * never its address: ids and other dynamic values are replaced by their
 * [param] names), the web build VERSION and the ORIGIN (what caught it). No message, stack, address,
 * query or user detail leaves the browser, so a report cannot carry personal
 * or organization data; the API checks every field's shape again. The API
 * counts the kinds and the operator is alerted when they spike
 * (server/docs/operations/monitoring.md, WebClientErrors); the log line
 * with the route and version says where to look.
 *
 * Reports are throttled per page load (one per kind a minute, ten in all) and
 * sent with a keepalive fetch so they survive a reload; reporting never
 * throws. Not sendBeacon: a beacon cannot carry the CSRF header every write
 * to the web server needs (src/lib/server-auth-cookies.ts).
 */

import { DEV_VERSION, getAppVersion } from '@/lib/app-version'
import { csrfHeaders } from '@/lib/csrf-client'

export type ClientErrorKind = 'chunk_load' | 'render' | 'unhandled' | 'other'

/** The error classes a report may name; anything else is "other". */
export type ClientErrorClass =
  | 'Error'
  | 'TypeError'
  | 'ReferenceError'
  | 'SyntaxError'
  | 'RangeError'
  | 'ChunkLoadError'
  | 'NetworkError'
  | 'other'

/**
 * What caught the error: a section's error boundary (`page`, the shell stayed
 * up), the root boundary (`app`, the whole app was replaced), the window's
 * `error` event or an unhandled `promise` rejection.
 */
export type ClientErrorOrigin = 'page' | 'app' | 'event' | 'promise'

export const CLIENT_ERRORS_ENDPOINT = '/api/v1/client-errors'

const PER_KIND_INTERVAL_MS = 60_000
const MAX_REPORTS_PER_PAGE = 10

const lastSent = new Map<ClientErrorKind, number>()
let sentThisPage = 0

const CHUNK_LOAD_PATTERNS = [
  /ChunkLoadError/i,
  /Loading (CSS )?chunk [\w-]+ failed/i,
  /Failed to fetch dynamically imported module/i,
  /Importing a module script failed/i,
  /module factory is not available/i,
  /error loading dynamically imported module/i,
]

/** Messages of a request that could not reach the server, per browser. */
const NETWORK_PATTERNS = [
  /^Failed to fetch$/i,
  /NetworkError when attempting to fetch resource/i,
  /^Load failed$/i,
  /^Network ?Error$/i,
]

const NAMED_CLASSES = new Set<ClientErrorClass>([
  'Error',
  'TypeError',
  'ReferenceError',
  'SyntaxError',
  'RangeError',
])

/**
 * The browser's own notice that a resize observer needs another frame. It
 * arrives as a window "error" event without an error object, changes nothing
 * for the person, and says nothing an operator can act on.
 */
const BROWSER_NOTICE =
  /^(Uncaught )?(Error: )?ResizeObserver loop (limit exceeded|completed with undelivered notifications)\.?$/i

/** errorClassOf names the class of an error from the fixed list. */
export function errorClassOf(error: unknown): ClientErrorClass {
  if (!(error instanceof Error)) return 'other'
  // Matched against fixed patterns only; never sent or shown.
  const text = [error.name, error.message].join(' ')
  if (CHUNK_LOAD_PATTERNS.some((re) => re.test(text))) return 'ChunkLoadError'
  if (error.name === 'NetworkError') return 'NetworkError'
  if (error.name === 'TypeError' && NETWORK_PATTERNS.some((re) => re.test(error.message.trim())))
    return 'NetworkError'
  return NAMED_CLASSES.has(error.name as ClientErrorClass)
    ? (error.name as ClientErrorClass)
    : 'other'
}

/** A static segment of a console route: lower-case letters and hyphens. */
const STATIC_SEGMENT = /^[a-z][a-z-]{0,39}$/

function decodeSegment(seg: string): string {
  try {
    return decodeURIComponent(seg)
  } catch {
    return seg
  }
}

/**
 * routePatternOf turns the page's address into its route template
 * (/findings/0190… becomes /findings/[id]): every segment that holds a
 * dynamic value is replaced by its param name, and any other segment that
 * is not a plain lower-case word (the console's static segments all are) by
 * [param], so an id never leaves the browser even without the params.
 */
export function routePatternOf(
  pathname: string,
  params?: Record<string, string | string[] | undefined> | null
): string {
  const segs = (pathname.split(/[?#]/)[0] ?? '').split('/').filter(Boolean)
  if (segs.length === 0) return '/'
  const out: (string | null)[] = segs.map(() => null)
  for (const [key, value] of Object.entries(params ?? {})) {
    if (value === undefined || !/^[a-z][a-z_]{0,30}$/i.test(key)) continue
    const name = key.toLowerCase()
    if (Array.isArray(value)) {
      if (value.length === 0) continue
      for (let i = 0; i + value.length <= segs.length; i++) {
        if (value.every((v, j) => decodeSegment(segs[i + j]) === v)) {
          out[i] = `[...${name}]`
          for (let j = 1; j < value.length; j++) out[i + j] = ''
          break
        }
      }
    } else {
      segs.forEach((seg, i) => {
        if (out[i] === null && decodeSegment(seg) === value) out[i] = `[${name}]`
      })
    }
  }
  const parts = segs
    .map((seg, i) => out[i] ?? (STATIC_SEGMENT.test(seg) ? seg : '[param]'))
    .filter((p) => p !== '')
  return '/' + parts.join('/')
}

let currentRoute = ''

/** setClientErrorRoute records the route template of the page shown now. */
export function setClientErrorRoute(pattern: string): void {
  currentRoute = pattern
}

/** classifyError tells a chunk-load failure from any other error. */
export function classifyError(error: unknown, fallback: ClientErrorKind): ClientErrorKind {
  const name = error instanceof Error ? error.name : ''
  const message = error instanceof Error ? error.message : typeof error === 'string' ? error : ''
  const text = `${name} ${message}`
  return CHUNK_LOAD_PATTERNS.some((re) => re.test(text)) ? 'chunk_load' : fallback
}

/**
 * reportClientError sends one error report to the API, throttled: the kind,
 * the class of `error` (errorClassOf), the route template of the page, the
 * web build version and what caught it, when known.
 */
export function reportClientError(
  kind: ClientErrorKind,
  error?: unknown,
  now: number = Date.now(),
  origin?: ClientErrorOrigin
): boolean {
  if (typeof window === 'undefined') return false
  if (sentThisPage >= MAX_REPORTS_PER_PAGE) return false
  const last = lastSent.get(kind)
  if (last !== undefined && now - last < PER_KIND_INTERVAL_MS) return false
  lastSent.set(kind, now)
  sentThisPage++

  try {
    const report = {
      kind,
      error_class: errorClassOf(error),
      route: currentRoute || routePatternOf(window.location.pathname),
      web_version: getAppVersion().version ?? DEV_VERSION,
      origin,
    }
    void fetch(CLIENT_ERRORS_ENDPOINT, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...csrfHeaders() },
      body: JSON.stringify(report),
      keepalive: true,
      credentials: 'same-origin',
    }).catch(() => {})
  } catch {
    // Reporting must never break the page.
  }
  return true
}

/**
 * installClientErrorListeners reports uncaught errors and unhandled
 * rejections. Returns the function that removes the listeners.
 */
export function installClientErrorListeners(): () => void {
  if (typeof window === 'undefined') return () => {}
  const onError = (event: ErrorEvent) => {
    if (!event.error && BROWSER_NOTICE.test((event.message ?? '').trim())) return
    const kind = classifyError(event.error ?? event.message, 'unhandled')
    reportClientError(kind, event.error, Date.now(), 'event')
  }
  const onRejection = (event: PromiseRejectionEvent) => {
    const kind = classifyError(event.reason, 'unhandled')
    reportClientError(kind, event.reason, Date.now(), 'promise')
  }
  window.addEventListener('error', onError)
  window.addEventListener('unhandledrejection', onRejection)
  return () => {
    window.removeEventListener('error', onError)
    window.removeEventListener('unhandledrejection', onRejection)
  }
}

/** Test hook: forget the throttle state. */
export function resetClientErrorThrottle(): void {
  lastSent.clear()
  sentThisPage = 0
  currentRoute = ''
}
