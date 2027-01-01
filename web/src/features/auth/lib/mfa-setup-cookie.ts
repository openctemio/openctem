/**
 * The setup token of an unfinished authenticator setup: only the browser that
 * was shown the secret holds it, and only that browser is shown the same QR
 * code again (server/docs/specs/authenticator-setup-keeps-its-code.md).
 * HttpOnly, never handed to the page. The API sets the same cookie on the
 * account routes (server/internal/infra/http/handler/cookie.go).
 */

/** The `__Host-` prefix pins it to this origin so no subdomain can plant one. */
export function mfaSetupCookieName(): string {
  return process.env.SECURE_COOKIES !== 'false' ? '__Host-mfa_setup' : 'mfa_setup'
}

/** As long as the API shows the same secret again. */
export const MFA_SETUP_MAX_AGE_SECONDS = 15 * 60

/** Longest setup token accepted from the API or a cookie. */
export const MAX_MFA_SETUP_TOKEN_LENGTH = 128

/**
 * The calls on which the API reads the cookie; no other call carries it. A new
 * one is added here, or the API never sees the token.
 */
const SETUP_TOKEN_CALLS = [
  /^users\/me\/2fa\/setup$/,
  /^me\/2fa\/replacement\/(start|complete)$/,
  // An owner with no authenticator yet types its first code here.
  /^organization\/settings\/sso\/drafts\/[^/]+\/turn-on$/,
]

export function readsSetupToken(method: string, path: string): boolean {
  return method === 'POST' && SETUP_TOKEN_CALLS.some((call) => call.test(path))
}
