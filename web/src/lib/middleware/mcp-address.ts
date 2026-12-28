/**
 * An AI application set up with the wrong address, POST /mcp instead of the MCP
 * endpoint /api/v1/mcp. No page has this path (/mcp/confirm/{id} is another),
 * so it is not a Server Action:
 * a fixed 404 names the right path, where the CSRF refusal of the page proxy
 * ("Missing or invalid CSRF token") would send the reader the wrong way.
 *
 * Exactly this method and path. Nothing of the request is read, repeated or
 * forwarded, no cookie is set and no code runs behind it; every other request
 * is checked as before.
 */

import { NextResponse, type NextRequest } from 'next/server'

const WRONG_MCP_PATH = '/mcp'

// i18n-ok: answer for a program in plain text, before any language is known
export const WRONG_MCP_ADDRESS_TEXT = 'There is no MCP server here. Its path is /api/v1/mcp.\n'

/** The 404 for POST /mcp, or null for any other request. */
export function handleWrongMcpAddress(req: NextRequest): NextResponse | null {
  if (req.method !== 'POST' || req.nextUrl.pathname !== WRONG_MCP_PATH) return null
  return new NextResponse(WRONG_MCP_ADDRESS_TEXT, {
    status: 404,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    },
  })
}
