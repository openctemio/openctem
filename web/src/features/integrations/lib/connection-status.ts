import { describeCode, safeText, type Translate } from '@/lib/api/error-message'
import { formatAbsoluteTime } from '@/lib/format-metric'

/** Codes whose fix is entering the API token again. */
const TOKEN_CODES = new Set([
  'INTEGRATION_NO_CREDENTIALS',
  'INTEGRATION_CREDENTIALS_UNREADABLE',
  'INTEGRATION_AUTH_FAILED',
])

/**
 * The status code of an e-mail channel whose mail server offers no sign-in
 * with a user name and password. Its English message ends with the methods
 * the server does offer: "Offered: NTLM, XOAUTH2."
 */
const MAIL_SIGN_IN_CODE = 'INTEGRATION_EMAIL_SIGN_IN_METHOD'
const OFFERED_METHODS = / Offered: ([A-Z0-9-]+(?:, [A-Z0-9-]+)*)\.$/

/** What to show for a connection that failed its test. */
export interface ConnectionProblem {
  message: string
  /** Label of the inline fix ("Add API token"), when there is one. */
  actionLabel?: string
  /** The fix is entering the API token again. */
  needsToken: boolean
}

/**
 * The words for a failed connection: from its status code when known, else
 * its stored sentence when that is safe to show, else the caller's sentence.
 * Never the raw stored text (older rows can hold an upstream error).
 */
export function connectionProblem(
  status: { status_code?: string; status_message?: string } | undefined,
  t: Translate,
  fallback: string
): ConnectionProblem {
  const code = status?.status_code
  const known = describeCode(code, t)
  if (known) {
    const methods =
      code === MAIL_SIGN_IN_CODE
        ? OFFERED_METHODS.exec(status?.status_message ?? '')?.[1]
        : undefined
    return {
      message: methods
        ? t(`errors.${MAIL_SIGN_IN_CODE}.offered`, known.message, { methods })
        : known.message,
      actionLabel: known.actionLabel,
      needsToken: TOKEN_CODES.has(code ?? ''),
    }
  }
  return { message: safeText(status?.status_message, fallback), needsToken: false }
}

/**
 * The status code the API stores when a member turns a connection off
 * (server: integration.StatusCodeDisabledByUser). Its English message is
 * "Disabled by user at <RFC 3339 time>"; rows written before the code
 * existed carry the same message with no code.
 */
export const DISABLED_BY_USER_CODE = 'INTEGRATION_DISABLED_BY_USER'
const DISABLED_BY_USER_PREFIX = 'Disabled by user at '

/** When a member turned the connection off, from its status, else null. */
export function disabledByUserAt(
  status: { status?: string; status_code?: string; status_message?: string } | undefined
): Date | null {
  if (!status || status.status !== 'disabled') return null
  const msg = status.status_message ?? ''
  if (status.status_code !== DISABLED_BY_USER_CODE && !msg.startsWith(DISABLED_BY_USER_PREFIX))
    return null
  const d = new Date(msg.slice(DISABLED_BY_USER_PREFIX.length).trim())
  return Number.isNaN(d.getTime()) ? new Date(NaN) : d
}

/**
 * The status code of a ticketing connection stopped with "Disconnect and keep
 * history" (server: integration.StatusCodeDisconnectedKeepHistory). Its
 * English message is "Disconnected at <RFC 3339 time>; issue links kept as
 * history".
 */
export const DISCONNECTED_KEEP_HISTORY_CODE = 'INTEGRATION_DISCONNECTED_KEEP_HISTORY'
const DISCONNECTED_PREFIX = 'Disconnected at '

/** When the connection was disconnected with its history kept, else null. */
export function disconnectedAt(
  status: { status?: string; status_code?: string; status_message?: string } | undefined
): Date | null {
  if (!status || status.status !== 'disabled') return null
  if (status.status_code !== DISCONNECTED_KEEP_HISTORY_CODE) return null
  const msg = status.status_message ?? ''
  const raw = msg.startsWith(DISCONNECTED_PREFIX)
    ? msg.slice(DISCONNECTED_PREFIX.length).split(';')[0].trim()
    : ''
  const d = new Date(raw)
  return Number.isNaN(d.getTime()) ? new Date(NaN) : d
}

/** The status code of a connected tracker whose account lacks a right in the default project. */
export const MISSING_RIGHTS_CODE = 'INTEGRATION_MISSING_RIGHTS'

/** The login is good, but the tracker did not say which rights the account has. */
export const RIGHTS_NOT_CHECKED_CODE = 'INTEGRATION_RIGHTS_NOT_CHECKED'

/** The platform's own network (its proxy) did not allow the connection. */
const NETWORK_REFUSED_CODE = 'INTEGRATION_NETWORK_REFUSED'

/** Failures that say nothing about the login: the tracker did not answer. */
const NO_ANSWER_CODES = new Set([
  'INTEGRATION_UNREACHABLE',
  'INTEGRATION_UPSTREAM_ERROR',
  'INTEGRATION_RATE_LIMITED',
])

/** The rights the server names (comma separated in status_message), as words. */
const RIGHT_KEYS = ['see_project', 'create_issues', 'add_comments', 'move_issues']

/**
 * The warning of a connected tracker whose account lacks rights in the
 * default project, or null. Only the known right tokens are used; the stored
 * text itself is never shown.
 */
function missingRightsNote(
  i: { status?: string; status_code?: string; status_message?: string },
  t: Translate
): string | null {
  if (i.status !== 'connected' || i.status_code !== MISSING_RIGHTS_CODE) return null
  const rights = (i.status_message ?? '')
    .split(',')
    .map((r) => r.trim())
    .filter((r) => RIGHT_KEYS.includes(r))
  if (rights.length === 0) return null
  const names = rights.map((r) => t(`ticketingIntegration.right.${r}`))
  return t(
    'ticketingIntegration.warning.missingRights',
    'Connected, but the account cannot {rights} in the default project.',
    { rights: names.join(', ') }
  )
}

/**
 * The one line under a connection's name or status in a list (hub, SCM,
 * notifications, SIEM, ticketing): why it failed, in the reader's language,
 * or when it was turned off, with the time in the reader's locale. Never the
 * stored English sentence when a code says what it means.
 */
export function connectionNote(
  i:
    | {
        status?: string
        status_code?: string
        status_message?: string
        sync_error?: string
      }
    | undefined,
  t: Translate,
  locale: string
): { text: string; tone: 'error' | 'muted' | 'warning' } | null {
  if (!i) return null
  const gone = disconnectedAt(i)
  if (gone) {
    const when = Number.isNaN(gone.getTime()) ? '' : formatAbsoluteTime(gone, locale)
    return {
      text: when
        ? t(
            'integrationsHub.note.disconnectedAt',
            'Disconnected on {date}. Issue links are kept as history.',
            { date: when }
          )
        : t('integrationsHub.note.disconnected', 'Disconnected. Issue links are kept as history.'),
      tone: 'muted',
    }
  }
  const off = disabledByUserAt(i)
  if (off) {
    const when = Number.isNaN(off.getTime()) ? '' : formatAbsoluteTime(off, locale)
    return {
      text: when
        ? t('integrationsHub.note.disabledAt', 'Turned off on {date}', { date: when })
        : t('integrationsHub.note.disabled', 'Turned off by a member'),
      tone: 'muted',
    }
  }
  // Only a tracker connection keeps "pending" with a code: it is tested again.
  // A network that stopped the request names itself, so the fix is clear.
  if (i.status === 'pending' && i.status_code === NETWORK_REFUSED_CODE)
    return { text: connectionProblem(i, t, '').message, tone: 'warning' }
  if (i.status === 'pending' && NO_ANSWER_CODES.has(i.status_code ?? ''))
    return { text: t('ticketingIntegration.warning.noAnswer'), tone: 'warning' }
  if (i.status === 'connected' && i.status_code === RIGHTS_NOT_CHECKED_CODE)
    return { text: t('ticketingIntegration.warning.rightsNotChecked'), tone: 'warning' }
  const warn = missingRightsNote(i, t)
  if (warn) return { text: warn, tone: 'warning' }
  if (i.status !== 'error' && !i.sync_error) return null
  const p = connectionProblem(
    { status_code: i.status_code, status_message: i.status_message || i.sync_error },
    t,
    t(
      'errors.INTEGRATION_TEST_FAILED',
      'The connection test failed. Check the settings and test again.'
    )
  )
  return { text: p.message, tone: 'error' }
}
