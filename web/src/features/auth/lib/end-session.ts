/**
 * Ending a session on the API and clearing its cookies. Server only: used by
 * the sign-out route (src/app/api/auth/logout) and the sign-out action.
 */
import { cookies } from 'next/headers'

import { authEndpoints } from '@/lib/api/endpoints'
import { browserContextHeaders } from '@/lib/api/browser-context-headers'
import { removeServerCookie } from '@/lib/cookies-server'
import { env } from '@/lib/env'
import { confirmSessionEnd } from '@/lib/confirm-session-end'
import { clearAccountOnlyMarker } from './account-session'

/** True when this browser still holds a session cookie. */
export async function holdsSession(): Promise<boolean> {
  const jar = await cookies()
  return jar.has(env.auth.cookieName) || jar.has(env.auth.refreshCookieName)
}

/**
 * Ends this browser's session on the API. False when the API did not confirm
 * it, so the session may still be alive there. The refresh token goes in the
 * body: it outlives the 15-minute access token, so a person who idled past
 * that still has the session ended.
 */
export async function endApiSession(attempts?: number): Promise<boolean> {
  const jar = await cookies()
  const accessToken = jar.get(env.auth.cookieName)?.value
  const refreshToken = jar.get(env.auth.refreshCookieName)?.value
  if (!accessToken && !refreshToken) return true
  const context = await browserContextHeaders()
  const answer = await confirmSessionEnd(
    (signal) =>
      fetch(`${env.api.url}${authEndpoints.logout()}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...context,
          ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
        },
        body: JSON.stringify(refreshToken ? { refresh_token: refreshToken } : {}),
        signal,
      }),
    attempts
  )
  return answer !== null
}

/** Clears every cookie that describes the session. */
export async function clearSessionCookies(): Promise<void> {
  await removeServerCookie(env.auth.cookieName)
  await removeServerCookie(env.auth.refreshCookieName)
  await removeServerCookie(env.cookies.tenant)
  await removeServerCookie(env.cookies.userInfo)
  await removeServerCookie(env.cookies.pendingTenants)
  await clearAccountOnlyMarker()
  await removeServerCookie('app_permissions') // Set by older versions.
}
