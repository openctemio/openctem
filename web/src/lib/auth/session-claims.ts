/**
 * What the browser may know about its session: who is signed in and when the
 * access token expires. Never the token itself.
 *
 * The access and refresh tokens live in httpOnly cookies only. Route handlers
 * that set them (the session refresh) read the claims here on the server and
 * send the browser this summary instead; the browser store keeps it to show
 * the user and to schedule the next refresh. Every API call from the browser
 * goes through the same-origin proxy, which attaches the token from the
 * cookie on the server side.
 */

export interface AuthUser {
  id: string
  email: string
  name?: string
  firstName?: string
  lastName?: string
  avatar?: string
  roles: string[]
  permissions?: string[]
  tenantId?: string
  tenantRole?: string
}

/** The session summary in a route handler's JSON body (data.session). */
export interface SessionSummary {
  /** Seconds until the access token expires, measured on the server. */
  expires_in: number
  user: AuthUser
}

/** The session as the browser keeps it: an absolute expiry on its own clock. */
export interface SessionSnapshot {
  /** When the access token expires (ms since the epoch, browser clock). */
  expiresAt: number
  user: AuthUser
}

interface TokenClaims {
  exp?: number
  sub?: string
  id?: string
  email?: string
  name?: string
  given_name?: string
  family_name?: string
  picture?: string
  roles?: string[]
  realm_access?: { roles?: string[] }
  permissions?: string[]
  tenant_id?: string
  tenant_role?: string
  role?: string
}

function decodeClaims(token: string): TokenClaims | null {
  const parts = token.split('.')
  if (parts.length !== 3) return null
  try {
    const binary = atob(parts[1].replace(/-/g, '+').replace(/_/g, '/'))
    // atob yields a Latin-1 binary string: decode it as UTF-8 so names with
    // accents, CJK or emoji survive.
    const text = new TextDecoder().decode(Uint8Array.from(binary, (c) => c.charCodeAt(0)))
    const claims = JSON.parse(text) as unknown
    return claims && typeof claims === 'object' ? (claims as TokenClaims) : null
  } catch {
    return null
  }
}

function stringList(value: unknown): string[] | undefined {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : undefined
}

function userFromClaims(claims: TokenClaims): AuthUser {
  return {
    id: claims.id || claims.sub || '',
    email: claims.email || '',
    name: claims.name,
    firstName: claims.given_name,
    lastName: claims.family_name,
    avatar: claims.picture,
    roles: stringList(claims.roles) || stringList(claims.realm_access?.roles) || [],
    permissions: stringList(claims.permissions) || [],
    tenantId: claims.tenant_id,
    tenantRole: claims.tenant_role || claims.role,
  }
}

/**
 * The summary of an access token for the browser, read on the server: the
 * user claims and the seconds left. Null for a token that is not a JWT or
 * carries no expiry. The token's signature is not checked here: the API
 * checks it on every call, and this only labels the UI.
 */
export function sessionSummaryFromToken(token: string, now = Date.now()): SessionSummary | null {
  const claims = decodeClaims(token)
  if (!claims || typeof claims.exp !== 'number') return null
  return {
    expires_in: Math.max(0, claims.exp - Math.floor(now / 1000)),
    user: userFromClaims(claims),
  }
}

function isAuthUser(value: unknown): value is AuthUser {
  if (!value || typeof value !== 'object') return false
  const u = value as Record<string, unknown>
  return typeof u.id === 'string' && typeof u.email === 'string' && Array.isArray(u.roles)
}

/**
 * The browser's snapshot from a route handler's session summary. Null when
 * the body carries none (an older server, or a malformed answer).
 */
export function snapshotFromSummary(value: unknown, now = Date.now()): SessionSnapshot | null {
  if (!value || typeof value !== 'object') return null
  const s = value as Record<string, unknown>
  if (typeof s.expires_in !== 'number' || !Number.isFinite(s.expires_in)) return null
  if (!isAuthUser(s.user)) return null
  return { expiresAt: now + Math.max(0, s.expires_in) * 1000, user: s.user }
}

/** A snapshot another tab announced, checked before it is applied. */
export function parseSnapshot(value: unknown): SessionSnapshot | null {
  if (!value || typeof value !== 'object') return null
  const s = value as Record<string, unknown>
  if (typeof s.expiresAt !== 'number' || !Number.isFinite(s.expiresAt)) return null
  if (!isAuthUser(s.user)) return null
  return { expiresAt: s.expiresAt, user: s.user }
}
