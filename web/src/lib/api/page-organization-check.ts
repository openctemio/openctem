/**
 * Server side of `X-Page-Organization` (design: src/lib/page-organization.ts):
 * the web server refuses a request whose page states another organization than
 * the session it would be sent with. The stated value is compared, never used.
 */

import { NextResponse } from 'next/server'

import { ORGANIZATION_MISMATCH_CODE, PAGE_ORGANIZATION_HEADER } from '@/lib/page-organization'

/** The organization the page states, or null when it states none. */
export function statedOrganization(request: { headers: Headers }): string | null {
  return request.headers.get(PAGE_ORGANIZATION_HEADER)
}

/**
 * The organization the access token is for, or undefined for a token without
 * one (account-only) or one that cannot be read. Not verified: the API
 * verifies the token, and opens no organization data without that claim.
 */
export function accessTokenOrganization(token: string): string | undefined {
  try {
    const claims: unknown = JSON.parse(
      Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8')
    )
    const tenant = (claims as { tenant?: unknown } | null)?.tenant
    return typeof tenant === 'string' && tenant ? tenant : undefined
  } catch {
    return undefined
  }
}

/**
 * True when the page states one organization and the session names another. A
 * session that names none is not a mismatch: the API answers TENANT_REQUIRED
 * and the page goes to the account space.
 */
export function organizationMismatch(
  stated: string | null,
  sessionOrganization: string | undefined
): boolean {
  return stated !== null && !!sessionOrganization && stated !== sessionOrganization
}

/**
 * The refusal of the /api/v1 proxy, in the API's error shape. The page words it
 * itself (src/lib/api/organization-mismatch.ts).
 */
export function organizationMismatchResponse(): NextResponse {
  return NextResponse.json(
    {
      error: ORGANIZATION_MISMATCH_CODE,
      code: ORGANIZATION_MISMATCH_CODE,
      message: 'The session is for another organization than the page',
    },
    { status: 409, headers: { 'Cache-Control': 'no-store' } }
  )
}

/** The refusal of /api/auth/refresh, in that route's shape. No cookie changes. */
export function renewalMismatchResponse(): NextResponse {
  return NextResponse.json(
    {
      success: false,
      error: {
        code: ORGANIZATION_MISMATCH_CODE,
        message: 'The session is for another organization than the page',
      },
    },
    { status: 409, headers: { 'Cache-Control': 'no-store' } }
  )
}
