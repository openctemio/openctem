/**
 * Cookie names shared by the sign-in server actions and the OAuth callback.
 * Kept out of the 'use server' modules, which may export only async
 * functions.
 */

import { CONTINUE_PATH } from '@/lib/middleware/config'

/** The second-factor challenge of a sign-in (httpOnly, never read by script). */
export const MFA_CHALLENGE_COOKIE = 'mfa_challenge'

/**
 * Set when the provider round trip links a provider to the signed-in account
 * (Account > Security) instead of signing in. Its value is the provider. The
 * API still refuses a link state on the sign-in callback and a sign-in state
 * on the link callback, so a wrong value only fails the round trip.
 */
export const OAUTH_LINK_INTENT_COOKIE = 'oauth_link_intent'

/**
 * Set when the SSO round trip links an organization's sign-in to the
 * signed-in account (Account > Security) instead of signing in. Its value is
 * the provider; the SSO callback then hands the code to the link route. The
 * API refuses a link state on the sign-in callback and a sign-in state on the
 * link callback, so a wrong value only fails the round trip.
 */
export const SSO_LINK_INTENT_COOKIE = 'sso_link_intent'

/**
 * Set ("1") when the SSO round trip signs in again to confirm an action: the
 * person is still signed in, and the new session replaces theirs. A wrong
 * value only changes which page a refusal lands on.
 */
export const SSO_REAUTH_COOKIE = 'sso_reauth'

/**
 * The organization a person just signed in to through its provider: the slug
 * the API answered, set by the SSO callback for /auth/continue, which reads it
 * once and deletes it. Never taken from an address, so a link cannot choose
 * the organization a signed-in person lands in (switching is a POST with the
 * CSRF check). Lax, not Strict: the way back from the provider is cross-site.
 */
export const SSO_LANDING_COOKIE = 'sso_landing'
/** Only the landing receives it. */
export const SSO_LANDING_COOKIE_PATH = CONTINUE_PATH
export const SSO_LANDING_COOKIE_MAX_AGE = 60

/**
 * The page before a sign-in page an organization entered. Both values are
 * signed by the API and only it reads them. "leaving" belongs to one attempt;
 * "left" lists the addresses this browser signed in through. The API sets and
 * reads the same "left" cookie for SAML.
 */
export function leavingCookieName(): string {
  return process.env.SECURE_COOKIES !== 'false' ? '__Host-sso_leaving' : 'sso_leaving'
}
export function leftCookieName(): string {
  return process.env.SECURE_COOKIES !== 'false' ? '__Host-sso_left' : 'sso_left'
}
export const LEFT_COOKIE_MAX_AGE = 90 * 24 * 60 * 60

/** The second steps the sign-in page knows; anything else is ignored. */
export const MFA_PURPOSES = ['verify', 'enroll'] as const

/**
 * The pending link a refused social sign-in left (409 OAUTH_ACCOUNT_EXISTS):
 * a secret the API stored only the hash of, for 10 minutes. HttpOnly, never
 * read by script; the `__Host-` prefix pins it to this origin so no subdomain
 * can plant one. After the person signs in to the account, the app asks them
 * to confirm the link; the API accepts it only for that account.
 */
export function pendingLinkCookieName(): string {
  return process.env.SECURE_COOKIES !== 'false' ? '__Host-oauth_pending_link' : 'oauth_pending_link'
}

/** Longest pending-link secret accepted from the API or a cookie. */
export const MAX_PENDING_LINK_LENGTH = 128
