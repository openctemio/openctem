/**
 * The words for the API's sign-in, SSO, SAML, social-login and invitation
 * refusals. The API answers each with a stable `code` (server/internal/infra/http/
 * handler/auth_error_codes.go) and an English sentence for API clients; the
 * console shows its own text from `errors.auth.<CODE>` in the person's
 * language and never the server's sentence when the code is known.
 */

import type { Translate } from '@/lib/api/error-message'

import type { LoginErrorCode } from './login-error'

export { lockedUntilVars } from '@/lib/api/locked-until'
import { LOCKED_UNTIL_KEY } from '@/lib/api/locked-until'
import { tooManyAttemptsText } from '@/lib/api/too-many-attempts'

/** Every code the sign-in API can answer with. Kept in step with the API table by a test. */
export const AUTH_ERROR_CODES = [
  'INVALID_CREDENTIALS',
  'ACCOUNT_LOCKED',
  'ACCOUNT_SUSPENDED',
  'EMAIL_NOT_VERIFIED',
  'EMAIL_NOT_AUTHORITATIVE',
  'SIGNUP_NOT_AVAILABLE',
  'SSO_REQUIRED',
  'ORGANIZATION_CREATION_DISABLED',
  'ORGANIZATION_URL_NOT_AVAILABLE',
  'ACCOUNT_CANNOT_JOIN_ORGANIZATION',
  'EMAIL_ALREADY_EXISTS',
  'INVALID_RESET_TOKEN',
  'INVALID_VERIFICATION_TOKEN',
  'PASSWORD_MISMATCH',
  'SESSION_LIMIT_REACHED',
  'ORGANIZATION_SUSPENDED',
  'ORGANIZATION_ACCESS_DENIED',
  'ORGANIZATION_REQUIRED',
  'MEMBERSHIP_SUSPENDED',
  'MFA_CHALLENGE_INVALID',
  'MFA_CODE_INVALID',
  'MFA_ENROLLMENT_REQUIRED',
  'MFA_IDP_EVIDENCE_REQUIRED',
  'OWN_SIGN_IN_REQUIRED',
  'MFA_NOT_SUPPORTED',
  'REAUTH_REQUIRED',
  'MFA_FEDERATED_SESSION',
  'MFA_NO_OWN_SIGN_IN',
  'SSO_BREAK_GLASS_NEEDS_MFA',
  'MFA_ALREADY_ENABLED',
  'SETUP_CODE_INVALID',
  'SETUP_CODE_NEEDED',
  'SETUP_CODE_LIMIT',
  'MFA_COUNTS_ELSEWHERE',
  'MFA_NOT_ENABLED',
  'MFA_NO_PENDING_SETUP',
  'MFA_UNAVAILABLE',
  'TOKEN_INVALID',
  'REFRESH_TOKEN_INVALID',
  'REFRESH_TOKEN_EXPIRED',
  'REFRESH_TOKEN_REUSED',
  'REFRESH_TOKEN_REVOKED',
  'SESSION_EXPIRED',
  'SESSION_REVOKED',
  'SESSION_NOT_FOUND',
  'TOKEN_FAMILY_MISMATCH',
  'SSO_NOT_CONFIGURED',
  'SSO_INVALID_STATE',
  'SSO_INVALID_REDIRECT',
  'SSO_EXCHANGE_FAILED',
  'SSO_USERINFO_FAILED',
  'SSO_INVALID_ID_TOKEN',
  'SSO_SIGN_IN_NOT_FRESH',
  'SSO_LINK_OTHER_ADDRESS',
  'SSO_NO_EMAIL',
  'SSO_REGISTRATION_DISABLED',
  'SSO_DOMAIN_NOT_ALLOWED',
  'SSO_AWAITING_APPROVAL',
  'SSO_NOT_A_MEMBER',
  'ACCOUNT_LINK_REQUIRED',
  'SSO_DIFFERENT_METHOD',
  'EMAIL_UNVERIFIED_AT_IDP',
  'USE_ADMIN_CONSOLE',
  'SAML_FAILED',
  'SAML_NO_STABLE_ID',
  'LIMIT_REACHED',
  'OAUTH_DISABLED',
  'OAUTH_PROVIDER_DISABLED',
  'OAUTH_INVALID_PROVIDER',
  'OAUTH_INVALID_STATE',
  'OAUTH_EXCHANGE_FAILED',
  'OAUTH_USERINFO_FAILED',
  'OAUTH_ACCOUNT_EXISTS',
  'OAUTH_NO_EMAIL',
  'OAUTH_USE_ORG_SSO',
  'IDENTITY_LINKED_ELSEWHERE',
  'PROVIDER_ALREADY_LINKED',
  'LAST_SIGN_IN_METHOD',
  'IDENTITY_MANAGED_BY_ORGANIZATION',
  'IDENTITY_NOT_FOUND',
  'PENDING_LINK_INVALID',
  'PENDING_LINK_SIGN_IN_REQUIRED',
  'LINK_PROOF_REQUIRED',
  'LINK_PROOF_FAILED',
  'LINK_PROOF_UNAVAILABLE',
  'INVITATION_ALREADY_MEMBER',
  'INVITATION_MEMBERSHIP_SUSPENDED',
  'INVITATION_FOR_ANOTHER_ADDRESS',
  'MEMBERSHIP_SUSPENDED_REACTIVATE',
  'INVITEE_NOT_ON_VERIFIED_DOMAIN',
  'INVITEE_DOMAIN_NOT_ALLOWED',
  'INVITATION_NO_LONGER_VALID',
  'PERSONAL_ACCOUNTS_BLOCKED',
  'INVITATION_RESEND_TOO_SOON',
  'INVITATIONS_RATE_LIMITED',
  'PASSWORD_TOO_SHORT',
  'PASSWORD_TOO_LONG',
  'PASSWORD_BREACHED',
  'PASSWORD_NO_UPPERCASE',
  'PASSWORD_NO_LOWERCASE',
  'PASSWORD_NO_NUMBER',
  'PASSWORD_NO_SPECIAL',
  'CAPTCHA_REQUIRED',
  // Not in the API's auth table: the shared rate limiter answers every sign-in
  // and recovery route with it (429). Without it here the form said only
  // "Sign-in failed", which reads like a wrong password.
  'RATE_LIMIT_EXCEEDED',
  // Not in the API's auth table: the API did not answer (signInRefusal).
  'SERVICE_UNAVAILABLE',
] as const

export type AuthErrorCode = (typeof AUTH_ERROR_CODES)[number]

const KNOWN: ReadonlySet<string> = new Set(AUTH_ERROR_CODES)

/** The request did not reach the web server (answer-or-unreachable.ts). */
export const UNREACHABLE = 'UNREACHABLE'

/** The web server answered, the API behind it did not. */
export const SERVICE_UNAVAILABLE: AuthErrorCode = 'SERVICE_UNAVAILABLE'

export function isAuthErrorCode(code: string | undefined | null): code is AuthErrorCode {
  return !!code && KNOWN.has(code)
}

/** The console's text for a sign-in code; undefined for any other value. */
export function describeAuthCode(
  code: string | undefined | null,
  t: Translate,
  vars?: Parameters<Translate>[2]
): string | undefined {
  if (!code || !KNOWN.has(code)) return undefined
  if (code === 'ACCOUNT_LOCKED' && vars?.until) return t(LOCKED_UNTIL_KEY, undefined, vars)
  if (code === 'RATE_LIMIT_EXCEEDED' && vars?.retryAfter) {
    return tooManyAttemptsText(t, String(vars.retryAfter))
  }
  return t(`errors.auth.${code}`, undefined, vars)
}

/** The Retry-After of a refusal as `vars` for the texts below. */
export function retryAfterVars(retryAfter: string | undefined): { retryAfter: string } | undefined {
  return retryAfter ? { retryAfter } : undefined
}

/**
 * What to show for a failed sign-in step: the coded text when the code is
 * known, else the caller's own sentence. The server's sentence is never shown.
 */
export function authErrorText(
  code: string | undefined | null,
  t: Translate,
  fallback: string,
  vars?: Parameters<Translate>[2]
): string {
  if (code === UNREACHABLE) {
    return t('errors.network', 'Could not reach the server. Check your connection and try again.')
  }
  return describeAuthCode(code, t, vars) ?? fallback
}

/**
 * The `/login?error=` code for a failed callback, from the API's error code.
 * Anything not listed is the generic callback failure, so the page never shows
 * more than the person can act on.
 */
const LOGIN_CODE_FOR_API_CODE: Readonly<Record<string, LoginErrorCode>> = {
  SSO_AWAITING_APPROVAL: 'awaiting_approval',
  SSO_NOT_A_MEMBER: 'not_member',
  LIMIT_REACHED: 'no_seat',
  SSO_DOMAIN_NOT_ALLOWED: 'domain_not_allowed',
  ACCOUNT_LINK_REQUIRED: 'link_required',
  SSO_REQUIRED: 'sso_required',
  SSO_SIGN_IN_NOT_FRESH: 'not_fresh',
  SSO_DIFFERENT_METHOD: 'different_method',
  USE_ADMIN_CONSOLE: 'use_console',
  EMAIL_UNVERIFIED_AT_IDP: 'email_unverified_at_idp',
  SAML_FAILED: 'saml_failed',
  SAML_NO_STABLE_ID: 'saml_no_stable_id',
  ACCOUNT_SUSPENDED: 'account_suspended',
  ORGANIZATION_SUSPENDED: 'organization_unavailable',
  ORGANIZATION_ACCESS_DENIED: 'not_member',
  EMAIL_NOT_VERIFIED: 'email_not_verified',
  OAUTH_ACCOUNT_EXISTS: 'account_exists',
  OAUTH_USE_ORG_SSO: 'use_org_sso',
  EMAIL_NOT_AUTHORITATIVE: 'link_required',
}

export function loginErrorCodeFor(code: string | undefined | null): LoginErrorCode {
  if (!code || !Object.prototype.hasOwnProperty.call(LOGIN_CODE_FOR_API_CODE, code)) {
    return 'callback_failed'
  }
  return LOGIN_CODE_FOR_API_CODE[code]
}
