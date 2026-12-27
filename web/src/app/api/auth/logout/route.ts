/**
 * POST /api/auth/logout: signs this browser out.
 *
 * A route and not a Server Action: its address is the same in every release,
 * so it also works from a tab that was left open during an upgrade. Keep it.
 *
 * `confirmed` says whether the API ended the session. The cookies are cleared
 * either way: the next person at this computer must not get in. The page then
 * says that the server could not confirm it (src/lib/sign-out.ts).
 */
import { NextResponse, type NextRequest } from 'next/server'

import { clearSessionCookies, endApiSession, holdsSession } from '@/features/auth/lib/end-session'
import { csrfRejection } from '@/lib/server-auth-cookies'

export async function POST(request: NextRequest): Promise<NextResponse> {
  // After days away the session and the CSRF cookie are both gone: there is
  // nothing left to end or to protect, and the person is signed out.
  if (!(await holdsSession())) return NextResponse.json({ success: true, confirmed: true })
  const csrf = csrfRejection(request)
  if (csrf) return csrf
  const confirmed = await endApiSession()
  await clearSessionCookies()
  return NextResponse.json({ success: true, confirmed })
}
