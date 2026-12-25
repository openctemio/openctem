/**
 * GET /api/v1/admin/web-version: the console's own build (Help > About), read
 * from the running server, so a tab opened before an upgrade shows the new
 * one. Like web-licenses it is a static route ahead of the admin API proxy,
 * under the path the console session cookie is scoped to; a browser without
 * that cookie gets nothing.
 */
import { NextResponse, type NextRequest } from 'next/server'

import { resolveWebBuildInfo } from '@/lib/version/web-build-info'

export const dynamic = 'force-dynamic'

const SESSION_COOKIE = 'admin_session'

export async function GET(request: NextRequest) {
  if (!request.cookies.get(SESSION_COOKIE)?.value) {
    return NextResponse.json({ error: 'unauthorized' }, { status: 401 })
  }
  return NextResponse.json(await resolveWebBuildInfo(), {
    headers: { 'Cache-Control': 'private, no-store' },
  })
}
