/**
 * The one path from a failed request to the words a person reads
 * (research 258, api docs/architecture/error-responses.md).
 *
 * - A registered API code is worded by the console: `errors.<CODE>` in the
 *   en and vi dictionaries, with `details.params` interpolated and an
 *   optional `errors.<CODE>.action` label for the inline fix.
 * - A generic code (BAD_REQUEST, NOT_FOUND, ...) keeps the server's more
 *   specific sentence when it is safe to show.
 * - An unexpected failure (5xx, network, a JavaScript error) shows the
 *   caller's "Could not …" sentence and a short request reference; never the
 *   raw text of the error.
 * - Nothing that looks like an entity id, SQL, a stack or an internal host
 *   is ever shown, whatever the source.
 */
import { toast } from 'sonner'

import { getDictionary, translate, type TranslateVars } from '@/lib/i18n'

import { ApiClientError, APPROVAL_REQUIRED_CODE, isReadOnlyModuleError } from './error-handler'
import { describePermissionDenied } from './permission-denied'
import { LOCKED_UNTIL_KEY, formatLockedUntil } from './locked-until'

// Joins regex alternatives; not a text separator.
const REGEX_ALTERNATION = '|'

export type Translate = (key: string, fallback?: string, vars?: TranslateVars) => string

/** What to show for one failure. */
export interface ErrorDescription {
  /** The sentence to show (translated when the code is known). */
  message: string
  /** The API code, when there is one. */
  code?: string
  /** The label of the inline fix for this code ("Add API token"), if any. */
  actionLabel?: string
  /** Short request reference for support, on unexpected failures. */
  reference?: string
  /** The full request id (for a copy button). */
  requestId?: string
}

const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i

// Mirrors api pkg/apierror/safe.go technicalRe: text only the server should see.
const TECHNICAL = new RegExp(
  [
    'sqlstate',
    '\\bpq: ',
    '\\bpgx\\b',
    'pgconn',
    '\\bsql: ',
    'duplicate key value',
    'violates [a-z -]*constraint',
    'null value in column',
    '\\brelation "',
    'syntax error at or near',
    '\\bdial (tcp|udp)\\b',
    'no such host',
    'connection refused',
    'connection reset',
    'i/o timeout',
    'context deadline exceeded',
    'context canceled',
    '\\bx509: ',
    '\\btls: ',
    'unexpected eof',
    'runtime error',
    'nil pointer',
    'goroutine \\d',
    '\\.go:\\d+',
    'json: cannot unmarshal',
    'go struct field',
    '<nil>',
    '%!',
    '\\bat [\\w.$<>]+ \\(.*:\\d+:\\d+\\)',
    'cannot read propert',
    'is not a function',
    'unexpected token',
    '(^|[\\s"\'(=])/(home|var|tmp|etc|usr|app|opt|root|proc|srv)/',
    '\\blocalhost:\\d+',
    '\\b127\\.0\\.0\\.1\\b',
    '\\.svc\\.cluster\\.local',
    '<html',
    '<!doctype',
    '\\{"[a-z_]+"\\s*:',
  ].join(REGEX_ALTERNATION),
  'i'
)

const MAX_MESSAGE = 300

/** A message that is fit to show a person: no id, no internal text, short. */
export function isSafeMessage(msg: unknown): msg is string {
  return (
    typeof msg === 'string' &&
    msg.trim() !== '' &&
    msg.length <= MAX_MESSAGE &&
    !UUID.test(msg) &&
    !TECHNICAL.test(msg)
  )
}

/** Codes too broad to beat the server's own (safe) sentence. */
const GENERIC_CODES = new Set([
  'BAD_REQUEST',
  'CONFLICT',
  'NOT_FOUND',
  'VALIDATION_FAILED',
  'VALIDATION_ERROR',
  'UNPROCESSABLE_ENTITY',
  'UNKNOWN_ERROR',
])

/** Failures whose cause the person cannot act on: reference for support. */
function isUnexpected(err: ApiClientError): boolean {
  return (
    err.statusCode >= 500 ||
    err.statusCode === 0 ||
    err.code === 'UNKNOWN_ERROR' ||
    err.code === 'NETWORK_ERROR' ||
    err.code === 'TIMEOUT'
  )
}

/** The first characters of a request id: enough to find it in the log. */
export function shortReference(requestId: string | undefined): string | undefined {
  if (!requestId) return undefined
  const clean = requestId.replace(/[^A-Za-z0-9._-]/g, '')
  return clean ? clean.slice(0, 8) : undefined
}

function safeParams(details: unknown): TranslateVars | undefined {
  const params = (details as { params?: unknown } | undefined)?.params
  if (!params || typeof params !== 'object') return undefined
  const out: TranslateVars = {}
  for (const [k, v] of Object.entries(params as Record<string, unknown>)) {
    if ((typeof v === 'string' && isSafeMessage(v)) || typeof v === 'number') out[k] = v
  }
  return out
}

function has(t: Translate, key: string): boolean {
  // translate() returns the key itself when nothing matches.
  return t(key, '\u0000') !== '\u0000'
}

/**
 * The console's words for an API code (also for a code stored on a row,
 * such as an integration's status_code). Undefined for an unknown code.
 */
export function describeCode(
  code: string | undefined | null,
  t: Translate,
  params?: TranslateVars
): ErrorDescription | undefined {
  if (!code || !/^[A-Z][A-Z0-9_]*$/.test(code)) return undefined
  if (code === 'ACCOUNT_LOCKED') {
    // A lockout the person already knows about says until when; the end
    // arrives as RFC 3339 and is shown in their own time.
    const until = formatLockedUntil(typeof params?.until === 'string' ? params.until : undefined)
    return {
      code,
      message: until ? t(LOCKED_UNTIL_KEY, undefined, { until }) : t('errors.auth.ACCOUNT_LOCKED'),
    }
  }
  const key = `errors.${code}`
  if (!has(t, key)) return undefined
  const actionKey = `${key}.action`
  return {
    code,
    message: t(key, undefined, params),
    actionLabel: has(t, actionKey) ? t(actionKey) : undefined,
  }
}

/**
 * The API validator's stock sentences about a field ("must be at least 2
 * characters", server pkg/validator formatErrorMessage) and the catalog key
 * of each, so a field error reads in the reader's language. English is the
 * same text the API sends.
 */
const FIELD_REASONS: readonly [pattern: RegExp, key: string, vars: readonly string[]][] = [
  [/^is required$/, 'required', []],
  [/^must be at least (\d+) characters$/, 'minChars', ['n']],
  [/^must be at most (\d+) characters$/, 'maxChars', ['n']],
  [/^must be at least (\d+) items$/, 'minItems', ['n']],
  [/^must be at most (\d+) items$/, 'maxItems', ['n']],
  [/^must be at least (-?\d+(?:\.\d+)?)$/, 'min', ['n']],
  [/^must be at most (-?\d+(?:\.\d+)?)$/, 'max', ['n']],
  [/^must be a valid email address$/, 'email', []],
  [/^must be a valid URL$/, 'url', []],
  [/^must be a valid UUID$/, 'uuid', []],
  [/^must be a valid slug \(lowercase letters, numbers, hyphens only\)$/, 'slug', []],
  [/^must be one of: (.+)$/, 'oneOf', ['list']],
]

/**
 * A field's validation sentence in the reader's language when it is one of
 * the validator's stock sentences; any other sentence as it is.
 */
export function fieldReasonText(message: string, t: Translate): string {
  for (const [pattern, key, names] of FIELD_REASONS) {
    const m = pattern.exec(message)
    if (!m) continue
    const vars = Object.fromEntries(names.map((name, i) => [name, m[i + 1]]))
    return t(`errors.fieldReason.${key}`, message, vars)
  }
  return message
}

/** Validation reasons ({field, message}[]) as one sentence, safe parts only. */
function validationReasons(details: unknown, t: Translate): string | undefined {
  const list = Array.isArray(details)
    ? details
    : Array.isArray((details as { errors?: unknown } | undefined)?.errors)
      ? (details as { errors: unknown[] }).errors
      : undefined
  if (!list) return undefined
  const reasons = (list as { field?: unknown; message?: unknown }[])
    .filter((d) => d && isSafeMessage(d.message))
    .map((d) => {
      const reason = fieldReasonText(d.message as string, t)
      return typeof d.field === 'string' && d.field && !UUID.test(d.field)
        ? `${d.field} ${reason}`
        : reason
    })
  return reasons.length > 0 ? reasons.join('. ') : undefined
}

/**
 * The request fields an API refusal names, from its validation details
 * (`[{field, message}]`, `{errors: [...]}` or `{field}`), so a form can mark
 * the field a refused save was about. Empty when the answer names none.
 */
export function apiErrorFields(err: unknown): string[] {
  if (!(err instanceof ApiClientError)) return []
  const details = err.details as { errors?: unknown; field?: unknown } | unknown[] | undefined
  const list: unknown[] = Array.isArray(details)
    ? details
    : Array.isArray(details?.errors)
      ? details.errors
      : details && typeof details === 'object'
        ? [details]
        : []
  const fields = list
    .map((d) => (d as { field?: unknown } | null)?.field)
    .filter((f): f is string => typeof f === 'string' && f !== '' && !UUID.test(f))
  return [...new Set(fields)]
}

/**
 * The API's own sentence about one field ("must be an http or https
 * address"), without the field name the joined description puts in front:
 * shown under that field. Undefined when the answer has no safe sentence for it.
 * With `t`, one of the validator's stock sentences is given in the reader's
 * language (`fieldReasonText`).
 */
export function apiFieldMessage(err: unknown, field: string, t?: Translate): string | undefined {
  if (!(err instanceof ApiClientError)) return undefined
  const details = err.details as { errors?: unknown } | unknown[] | undefined
  const list: unknown[] = Array.isArray(details)
    ? details
    : Array.isArray(details?.errors)
      ? details.errors
      : details && typeof details === 'object'
        ? [details]
        : []
  const hit = list.find((d) => (d as { field?: unknown } | null)?.field === field) as
    { message?: unknown } | undefined
  if (!hit || !isSafeMessage(hit.message)) return undefined
  return t ? fieldReasonText(hit.message, t) : hit.message
}

/**
 * Describe any thrown value. `fallback` is the caller's "Could not …"
 * sentence, used whenever the cause is not something the person can act on.
 */
export function describeApiError(err: unknown, t: Translate, fallback?: string): ErrorDescription {
  const generic = fallback || t('errors.generic', 'Could not complete this. Try again.')
  if (err instanceof ApiClientError) {
    const requestId = err.requestId
    if (err.code === 'FORBIDDEN') {
      const why = describePermissionDenied(err.details)
      if (why) return { message: why, code: err.code }
    }
    // These carry an actionable, server-written sentence.
    if (
      (err.code === APPROVAL_REQUIRED_CODE || isReadOnlyModuleError(err)) &&
      isSafeMessage(err.message)
    ) {
      return { message: err.message, code: err.code }
    }
    const reasons = validationReasons(err.details, t)
    if (reasons) return { message: reasons, code: err.code }
    if (isUnexpected(err)) {
      const known = err.code !== 'UNKNOWN_ERROR' ? describeCode(err.code, t) : undefined
      const network = err.code === 'NETWORK_ERROR' || err.statusCode === 0
      return {
        message: network ? t('errors.network') : generic,
        code: known?.code ?? err.code,
        reference: shortReference(requestId),
        requestId,
      }
    }
    // A code with sub-reasons (APPROVER_NOT_ELIGIBLE: asset_owner, requester...)
    // has its own sentence per reason: errors.<CODE>.<reason>.
    const reason = (err.details as { reason?: unknown } | undefined)?.reason
    if (typeof reason === 'string' && /^[a-z][a-z0-9_]*$/.test(reason)) {
      const key = `errors.${err.code}.${reason}`
      if (has(t, key)) return { code: err.code, message: t(key) }
    }
    const known = describeCode(err.code, t, safeParams(err.details))
    if (known && !GENERIC_CODES.has(err.code)) return known
    if (isSafeMessage(err.message)) return { message: err.message, code: err.code }
    if (known) return known
    return { message: generic, code: err.code, reference: shortReference(requestId), requestId }
  }
  // A plain Error a caller threw with its own sentence is shown; a runtime
  // error (TypeError, "Failed to fetch") is not.
  if (err instanceof Error) {
    if (err.name === 'Error' && isSafeMessage(err.message)) return { message: err.message }
    return { message: generic }
  }
  if (isSafeMessage(err)) return { message: err }
  return { message: generic }
}

const NO_REASON = '\u0000no-reason'

/**
 * The reason a failure gives on its own (a code worded by the console, a safe
 * server sentence, a network problem), or undefined when all there is would be
 * the generic "Could not ... Try again". An error block with a Retry button
 * shows this under its title and shows nothing else: the button says "try
 * again".
 */
export function errorReason(err: unknown, t: Translate): string | undefined {
  const d = describeApiError(err, t, NO_REASON)
  return d.message === NO_REASON ? undefined : d.message
}

/** The description as one line, with the reference when there is one. */
export function errorText(d: ErrorDescription, t: Translate): string {
  return d.reference
    ? `${d.message} ${t('errors.reference', undefined, { id: d.reference })}`
    : d.message
}

/** Translator for code that has no React context: the page's language. */
export function documentTranslate(): Translate {
  const lang = typeof document !== 'undefined' ? document.documentElement.lang : undefined
  const dict = getDictionary(lang || undefined)
  return (key, fallback, vars) => translate(dict, key, fallback, vars)
}

/** One-line message outside React (getErrorMessage uses it). */
export function apiErrorMessage(
  err: unknown,
  fallback?: string,
  t: Translate = documentTranslate()
): string {
  return errorText(describeApiError(err, t, fallback), t)
}

/**
 * Toast a failed action: the sentence, and the reference as the description
 * on unexpected failures. The same failure twice replaces the first toast
 * instead of stacking. No action buttons in toasts: a fix belongs where the
 * thing is (a row, a form).
 */
export function toastError(
  err: unknown,
  fallback?: string,
  t: Translate = documentTranslate()
): ErrorDescription {
  const d = describeApiError(err, t, fallback)
  toast.error(d.message, {
    id: `api-error:${d.code ?? ''}:${d.message}`,
    description: d.reference ? t('errors.reference', undefined, { id: d.reference }) : undefined,
  })
  return d
}

/**
 * A server-written sentence (a result's `error`, a stored status text) when
 * it is safe to show, else the caller's own sentence.
 */
export function safeText(msg: unknown, fallback: string): string {
  return isSafeMessage(msg) ? msg : fallback
}

/**
 * Words for an API code outside React (the page's language), else the safe
 * server sentence, else the caller's sentence.
 */
export function codeText(
  code: string | undefined,
  serverMessage: unknown,
  fallback: string
): string {
  return describeCode(code, documentTranslate())?.message ?? safeText(serverMessage, fallback)
}
