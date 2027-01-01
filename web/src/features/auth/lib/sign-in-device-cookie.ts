/**
 * The known-browser cookie (server/docs/specs/sign-in-with-the-right-password.md).
 * The API gives it after a completed sign-in; it signs nobody in, it says which
 * count a password try goes into. The web server calls the API itself, so it
 * carries the cookie both ways. HttpOnly, never handed to the page.
 */

import { cookies } from 'next/headers'

const NAME = 'sign_in_device'
/** The `__Host-` prefix pins it to this origin so no subdomain can plant one. */
const HOST_NAME = `__Host-${NAME}`
const MAX_AGE_SECONDS = 180 * 24 * 60 * 60
const VALUE = /^[A-Za-z0-9._~-]{1,1024}$/

export function signInDeviceCookieName(): string {
  return process.env.SECURE_COOKIES !== 'false' ? HOST_NAME : NAME
}

/** The browser's cookie, to send with a sign-in call to the API. */
export async function signInDeviceHeaders(): Promise<Record<string, string>> {
  const value = (await cookies()).get(signInDeviceCookieName())?.value
  if (!value || !VALUE.test(value)) return {}
  // The API names it by its own cookie settings, so both names are sent.
  return { Cookie: `${NAME}=${value}; ${HOST_NAME}=${value}` }
}

/** Keeps the cookie an answer of the API set, if it set one. */
export async function keepSignInDeviceCookie(response: Response): Promise<void> {
  for (const raw of response.headers.getSetCookie?.() ?? []) {
    const pair = raw.split(';', 1)[0] ?? ''
    const eq = pair.indexOf('=')
    const name = pair.slice(0, eq).trim()
    if (eq === -1 || (name !== NAME && name !== HOST_NAME)) continue
    const value = pair.slice(eq + 1).trim()
    if (!VALUE.test(value)) continue
    ;(await cookies()).set(signInDeviceCookieName(), value, {
      httpOnly: true,
      secure: process.env.SECURE_COOKIES !== 'false',
      sameSite: 'strict',
      maxAge: MAX_AGE_SECONDS,
      path: '/',
    })
  }
}
