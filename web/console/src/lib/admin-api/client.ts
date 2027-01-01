/**
 * Fetch client for the platform admin console. Requests go to the dedicated
 * /api/v1/admin proxy, which forwards only the admin_* cookies. Writes carry
 * the double-submit CSRF header: the console session's token, which the API
 * returns in the body of the sign-in and validate responses and this module
 * keeps in memory only (no console secret is ever readable in a cookie: on a
 * second port of the tenant host the two sites share the host's cookies).
 * Before a session exists, the sign-in steps echo the page's console_csrf (as
 * the global fetch wrapper, src/lib/csrf-client.ts, would).
 */

import { CONSOLE_CSRF_COOKIE } from '@console/lib/csrf-cookie'
import { SECOND_APPROVAL_REQUIRED } from './second-approval'

export const ADMIN_API = '/api/v1/admin'
/** The page CSRF cookie, echoed only by the sign-in steps before a session exists. */
const PAGE_CSRF_COOKIE = CONSOLE_CSRF_COOKIE

/** The console session's CSRF token, in memory only. */
let sessionCsrf: string | null = null

/** Replaces (or, with null, forgets) the console session's CSRF token. */
export function setAdminCsrfToken(token: string | null) {
  sessionCsrf = token
}

/** A csrf_token in a response: top level (validate, TOTP step) or under `admin` (IdP callback). */
function csrfFrom(data: unknown): string | undefined {
  if (!data || typeof data !== 'object') return undefined
  const top = (data as { csrf_token?: unknown }).csrf_token
  if (typeof top === 'string' && top) return top
  const nested = (data as { admin?: { csrf_token?: unknown } }).admin?.csrf_token
  return typeof nested === 'string' && nested ? nested : undefined
}

/** Responses that end the console session: the token goes with it. */
const SESSION_ENDING = new Set(['/auth/logout', '/auth/password'])

/**
 * Protected console actions (identity, privilege and platform-trust changes)
 * need a fresh confirmation: an authenticator code in this header, or a
 * security-key step-up that opens the session's five-minute window (the action
 * is then retried without a code). The API answers ADMIN_STEP_UP_REQUIRED
 * (401, route level), STEP_UP_REQUIRED (401, actions whose form carries the
 * code) or WEBAUTHN_REQUIRED (403, only a security key is accepted), and the
 * console asks and retries. A code the form sent itself and the route refused
 * is the form's to correct (see stepUpRequest).
 */
export const ADMIN_STEP_UP_HEADER = 'X-Admin-Step-Up'
const ADMIN_CONFIRM_HEADER = 'X-Admin-Confirm'
export const ADMIN_STEP_UP_REQUIRED = 'ADMIN_STEP_UP_REQUIRED'
/**
 * In place of a code (`totp_code` or `stepUpCode`): the form left its code
 * field out because the session's step-up window is open. No code is sent,
 * and a refusal goes back to the form, which then shows the field; the
 * step-up dialog does not open over it.
 */
export const STEP_UP_IN_WINDOW = 'window'
export const ADMIN_FORM_STEP_UP_REQUIRED = 'STEP_UP_REQUIRED'
export const WEBAUTHN_REQUIRED = 'WEBAUTHN_REQUIRED'
export const FACTOR_ENROLLMENT_REQUIRED = 'FACTOR_ENROLLMENT_REQUIRED'
/** Confirmations asked for one action before giving up. */
const STEP_UP_ATTEMPTS = 3

/** The one action a confirmation asked while unlocking also covers. */
export interface AdminUnlockConfirm {
  action: string
  target: string
  nonce: string
  /** How long the unlock lasts. */
  minutes: number
  /** What the action is called on screen. */
  label: string
}

/** What the step-up dialog is asked for. */
export interface AdminStepUpRequest {
  /** Only a security key is accepted (403 WEBAUTHN_REQUIRED). */
  keyOnly: boolean
  /**
   * The code belongs in the form (STEP_UP_REQUIRED): the dialog offers only a
   * security key, and gives up at once when the administrator has none.
   */
  formCode: boolean
  /** The action asks each time: a confirmation covers it and nothing else. */
  everyTime?: true
  /**
   * The one action a security key has to confirm, named by the API's refusal
   * (details.action). Without it the key opens the five-minute window.
   */
  action?: string
  /** The API's refusal of the previous code, if any. */
  problem?: string
  /** The request unlocks the session and covers one action with it. */
  unlock?: AdminUnlockConfirm
}

/** A code to send in the header, or a security-key step-up that already passed. */
export type AdminStepUpAnswer = { kind: 'code'; code: string } | { kind: 'key' }

/** Asks the administrator to confirm. Resolves to null when they cancel. */
export type AdminStepUpPrompt = (request: AdminStepUpRequest) => Promise<AdminStepUpAnswer | null>

let stepUpPrompt: AdminStepUpPrompt | null = null

/** Registers the console's step-up dialog (one per console shell). */
export function setAdminStepUpPrompt(prompt: AdminStepUpPrompt | null) {
  stepUpPrompt = prompt
}

let enrollmentListener: (() => void) | null = null

/**
 * Registers the shell's reaction to 403 FACTOR_ENROLLMENT_REQUIRED: the
 * console requires security keys and this administrator has not registered
 * them, so only the enrollment page can work.
 */
export function setAdminEnrollmentListener(listener: (() => void) | null) {
  enrollmentListener = listener
}

/**
 * Reads the console makes on its own (the periodic refresh of an open page)
 * carry this header, so the API does not count them as activity and an
 * unattended tab still reaches the 15-minute idle timeout. A read counts as
 * background when the page is hidden or nobody pressed a key, clicked or
 * touched it for a minute. It never grants anything; writes never carry it.
 */
export const ADMIN_BACKGROUND_HEADER = 'X-Admin-Background'
/** How long after the last key, click or touch a read still counts as the administrator's. */
export const INTERACTION_WINDOW_MS = 60_000

let lastInteraction = Date.now()

/** Records that the administrator used the page now (tests call it directly). */
export function noteAdminInteraction(at: number = Date.now()) {
  lastInteraction = at
}

if (typeof window !== 'undefined') {
  const note = () => noteAdminInteraction()
  for (const type of ['pointerdown', 'keydown', 'touchstart'] as const) {
    window.addEventListener(type, note, { capture: true, passive: true })
  }
}

/** Whether a read now is the console's own, not the administrator's. */
export function isBackgroundRead(now: number = Date.now()): boolean {
  if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return true
  return now - lastInteraction > INTERACTION_WINDOW_MS
}

/**
 * A catastrophic action (a new super admin, security keys off, sign-up opened,
 * an audit chain re-signed, ...) needs another super admin's approval first:
 * the API answers 428 with this code and names the action and its exact target.
 */
export { SECOND_APPROVAL_REQUIRED }

/** What a SECOND_APPROVAL_REQUIRED refusal names. */
export interface AdminApprovalNeeded {
  action: string
  target: string
  target_label?: string
  /** The caller's open request for the same action and target, if any. */
  pending_approval_id?: string
  /** The reason typed for the refused action: the request starts with it. */
  reason?: string
  /** See AdminApprovalContext. */
  keepPage?: boolean
  onSent?: () => void
}

/** What the page that starts an action needs from the approval dialog. */
export interface AdminApprovalContext {
  /** The page shows something it cannot show again: offer no link away from it. */
  keepPage?: boolean
  /** Called when the approval was asked for (not when the dialog is closed). */
  onSent?: () => void
}

let approvalPrompt: ((needed: AdminApprovalNeeded) => void) | null = null

/** Registers the console's approval dialog (one per console shell). */
export function setAdminApprovalPrompt(prompt: ((needed: AdminApprovalNeeded) => void) | null) {
  approvalPrompt = prompt
}

function typedReason(body: unknown): string | undefined {
  if (!body || typeof body !== 'object' || !('reason' in body)) return undefined
  const { reason } = body as { reason?: unknown }
  return typeof reason === 'string' && reason.trim() ? reason.trim() : undefined
}

function approvalNeeded(err: unknown): AdminApprovalNeeded | null {
  if (!(err instanceof AdminApiError) || err.code !== SECOND_APPROVAL_REQUIRED) return null
  const d = err.details as Partial<AdminApprovalNeeded> | undefined
  if (!d || typeof d.action !== 'string' || typeof d.target !== 'string') return null
  return d as AdminApprovalNeeded
}

export class AdminApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code?: string,
    /** The API's structured detail for the refusal, when it sends one. */
    readonly details?: unknown,
    /** The answer's Retry-After header (seconds or an HTTP date). */
    readonly retryAfter?: string
  ) {
    super(message)
    this.name = 'AdminApiError'
  }
}

function readCookie(name: string): string | undefined {
  if (typeof document === 'undefined') return undefined
  const prefix = `${name}=`
  for (const part of document.cookie.split(';')) {
    const c = part.trim()
    if (c.startsWith(prefix)) return decodeURIComponent(c.slice(prefix.length))
  }
  return undefined
}

export interface AdminFetchInit {
  method?: string
  body?: unknown
  /** A code the caller already asked for (sent as the step-up header). */
  stepUpCode?: string
  /** Gives the request up (a sign-out must not hang). */
  signal?: AbortSignal
  /** For the approval dialog, should the action need one; never sent. */
  approval?: AdminApprovalContext
  /** The value of the unlock that confirmed this action (X-Admin-Confirm). */
  confirmNonce?: string
  /** For the security key dialog of an unlock that covers an action. */
  unlock?: AdminUnlockConfirm
}

/**
 * A form that already asked for a fresh code sends it in `totp_code`; it goes
 * in the step-up header too, so the route confirms it once and no second
 * prompt appears.
 */
function bodyStepUpCode(body: unknown): string | undefined {
  if (typeof FormData !== 'undefined' && body instanceof FormData) {
    const v = body.get('totp_code')
    return typeof v === 'string' && v ? v : undefined
  }
  if (body && typeof body === 'object' && 'totp_code' in body) {
    const v = (body as { totp_code?: unknown }).totp_code
    return typeof v === 'string' && v ? v : undefined
  }
  return undefined
}

/** Second steps of a sign-in: a refusal there is the answer, not a step-up. */
const SIGN_IN_PATHS = new Set(['/auth/session', '/auth/mfa', '/auth/recovery'])

/** The body without the form's code, for a retry inside a key step-up window. */
function withoutBodyCode(body: unknown): unknown {
  if (typeof FormData !== 'undefined' && body instanceof FormData) {
    if (!body.has('totp_code')) return body
    const copy = new FormData()
    body.forEach((v, k) => {
      if (k !== 'totp_code') copy.append(k, v)
    })
    return copy
  }
  if (body && typeof body === 'object' && !Array.isArray(body) && 'totp_code' in body) {
    const { totp_code: _drop, ...rest } = body as Record<string, unknown>
    void _drop
    return rest
  }
  return body
}

/**
 * The step-up the refusal asks for, or null when it is not one.
 *
 * `codeOwner` is who supplied the code that was sent: the caller (the form's
 * own code field, `totp_code` or `stepUpCode`) or this dialog. A refused code
 * the caller supplied (wrong, or already used) goes back to the caller, which
 * shows the refusal under its field and keeps its dialog usable. Opening the
 * step-up dialog instead would stack a second modal over the form's dialog:
 * the form's field sits under that overlay, its action stays pending, and the
 * administrator sees a dimmed dialog that takes no input. Only a code this
 * dialog asked for is asked for again.
 */
function stepUpRequest(
  err: unknown,
  codeOwner: 'none' | 'caller' | 'dialog'
): AdminStepUpRequest | null {
  if (!(err instanceof AdminApiError)) return null
  const everyTime =
    (err.details as { every_time?: unknown } | undefined)?.every_time === true || undefined
  const named = (err.details as { action?: unknown } | null | undefined)?.action
  const action = typeof named === 'string' ? named : undefined
  if (err.code === ADMIN_STEP_UP_REQUIRED) {
    if (codeOwner === 'caller') return null
    return {
      keyOnly: false,
      formCode: false,
      everyTime,
      action,
      problem: codeOwner === 'dialog' ? err.message : undefined,
    }
  }
  if (err.code === WEBAUTHN_REQUIRED && err.status === 403)
    return { keyOnly: true, formCode: false, action, everyTime }
  if (err.code === ADMIN_FORM_STEP_UP_REQUIRED && err.status === 401 && codeOwner === 'none')
    return { keyOnly: true, formCode: true, everyTime }
  return null
}

export async function adminFetch<T>(path: string, init: AdminFetchInit = {}): Promise<T> {
  let request = init
  let code = init.stepUpCode ?? bodyStepUpCode(init.body)
  let codeOwner: 'none' | 'caller' | 'dialog' = code ? 'caller' : 'none'
  if (code === STEP_UP_IN_WINDOW) {
    code = undefined
    request = { ...init, stepUpCode: undefined, body: withoutBodyCode(init.body) }
  }
  // The sign-in steps and the key step-up itself never ask for a step-up.
  const canPrompt =
    !SIGN_IN_PATHS.has(path) &&
    !path.startsWith('/auth/step-up/') &&
    !path.startsWith('/auth/webauthn/session')
  for (let attempt = 1; ; attempt++) {
    try {
      return await adminRequest<T>(path, request, code)
    } catch (err) {
      // The action stays refused; the dialog lets the administrator ask
      // another super admin, then repeat it.
      const needed = approvalNeeded(err)
      if (needed) {
        const reason = typedReason(request.body)
        approvalPrompt?.({ ...needed, ...(reason ? { reason } : {}), ...request.approval })
        throw err
      }
      const prompt = stepUpPrompt
      const ask = canPrompt && attempt <= STEP_UP_ATTEMPTS ? stepUpRequest(err, codeOwner) : null
      if (!ask || !prompt) throw err
      const answer = await prompt(request.unlock ? { ...ask, unlock: request.unlock } : ask)
      if (!answer) throw err
      if (answer.kind === 'code') {
        code = answer.code
        codeOwner = 'dialog'
      } else {
        // The key confirmed this action, or opened this session's step-up
        // window: the same request, without any code, now passes.
        code = undefined
        codeOwner = 'none'
        request = { ...request, stepUpCode: undefined, body: withoutBodyCode(request.body) }
      }
    }
  }
}

async function adminRequest<T>(
  path: string,
  init: AdminFetchInit,
  stepUpCode?: string
): Promise<T> {
  const method = init.method ?? 'GET'
  const headers: Record<string, string> = { Accept: 'application/json' }
  // A FormData body (a file upload) sets its own multipart content type.
  const isForm = typeof FormData !== 'undefined' && init.body instanceof FormData
  if (init.body !== undefined && !isForm) headers['Content-Type'] = 'application/json'
  if (method !== 'GET' && method !== 'HEAD') {
    const csrf = sessionCsrf ?? readCookie(PAGE_CSRF_COOKIE)
    if (csrf) headers['X-CSRF-Token'] = csrf
    if (stepUpCode) headers[ADMIN_STEP_UP_HEADER] = stepUpCode
    if (init.confirmNonce) headers[ADMIN_CONFIRM_HEADER] = init.confirmNonce
  }
  if ((method === 'GET' || method === 'HEAD') && isBackgroundRead()) {
    headers[ADMIN_BACKGROUND_HEADER] = '1'
  }

  const res = await fetch(`${ADMIN_API}${path}`, {
    method,
    headers,
    body:
      init.body === undefined
        ? undefined
        : isForm
          ? (init.body as FormData)
          : JSON.stringify(init.body),
    credentials: 'same-origin',
    cache: 'no-store',
    ...(init.signal ? { signal: init.signal } : {}),
  })

  if (SESSION_ENDING.has(path) && res.ok) sessionCsrf = null
  if (res.status === 401 && path === '/auth/validate') sessionCsrf = null
  if (res.status === 204) return undefined as T
  const text = await res.text()
  let data: unknown = undefined
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = undefined
    }
  }
  if (!res.ok) {
    const body = (data ?? {}) as {
      message?: string
      error?: string
      code?: string
      details?: unknown
    }
    if (res.status === 403 && body.code === FACTOR_ENROLLMENT_REQUIRED) enrollmentListener?.()
    throw new AdminApiError(
      body.message || body.error || res.statusText,
      res.status,
      body.code,
      body.details,
      res.headers.get('Retry-After') ?? undefined
    )
  }
  const token = csrfFrom(data)
  if (token) sessionCsrf = token
  return data as T
}

/** SWR fetcher for GET paths under /api/v1/admin. */
export const adminFetcher = <T>(path: string) => adminFetch<T>(path)
