/**
 * Auth Store Tests
 *
 * Tests for the Zustand authentication state store. The store keeps the user
 * and the session expiry, never a token (the tokens stay in httpOnly cookies).
 */

import { describe, it, expect, beforeEach, vi, afterEach } from 'vitest'
import { loginPageUrl, useAuthStore, type AuthUser } from '../auth-store'
import { signOutOrSay } from '@/lib/sign-out'

// Mock external dependencies
vi.mock('@/lib/sign-out', () => ({
  signOutOrSay: vi.fn(async (_target: string, signedOut?: () => void) => {
    signedOut?.()
    return true
  }),
}))
vi.mock('@/lib/permission-storage', () => ({
  clearAllStoredPermissions: vi.fn(),
}))

vi.mock('@/lib/logo-storage', () => ({
  clearAllLogoCaches: vi.fn(),
}))

vi.mock('@/features/auth/actions/local-auth-actions', () => ({
  localLogoutAction: vi.fn(() => Promise.resolve()),
}))

function user(overrides: Partial<AuthUser> = {}): AuthUser {
  return {
    id: 'user-123',
    email: 'test@example.com',
    name: 'Test User',
    roles: ['user'],
    permissions: ['assets:read', 'findings:read'],
    tenantId: 'tenant-abc',
    tenantRole: 'member',
    ...overrides,
  }
}

/** Applies a session that expires in the given number of seconds. */
function applySession(expiresInSeconds = 3600, overrides: Partial<AuthUser> = {}) {
  useAuthStore.getState().applySession({
    expiresAt: Date.now() + expiresInSeconds * 1000,
    user: user(overrides),
  })
}

// ============================================
// TEST SUITE
// ============================================

describe('useAuthStore', () => {
  beforeEach(() => {
    useAuthStore.setState({
      status: 'unauthenticated',
      user: null,
      expiresAt: null,
      error: null,
    })
    vi.clearAllMocks()
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  describe('initial state', () => {
    it('is unauthenticated with no user, expiry or error', () => {
      const state = useAuthStore.getState()
      expect(state.status).toBe('unauthenticated')
      expect(state.user).toBeNull()
      expect(state.expiresAt).toBeNull()
      expect(state.error).toBeNull()
    })

    it('has no field that could hold a token', () => {
      applySession()
      expect(JSON.stringify(useAuthStore.getState())).not.toMatch(/token/i)
    })
  })

  describe('applySession', () => {
    it('sets the authenticated status, the user and the expiry', () => {
      applySession(3600, { id: 'user-456', email: 'john@example.com', tenantRole: 'admin' })
      const state = useAuthStore.getState()
      expect(state.status).toBe('authenticated')
      expect(state.user?.id).toBe('user-456')
      expect(state.user?.email).toBe('john@example.com')
      expect(state.user?.tenantRole).toBe('admin')
      expect(state.expiresAt).toBeGreaterThan(Date.now())
    })

    it('replaces the user on the next refresh', () => {
      applySession(3600, { email: 'old@example.com' })
      applySession(3600, { email: 'new@example.com' })
      expect(useAuthStore.getState().user?.email).toBe('new@example.com')
      expect(useAuthStore.getState().status).toBe('authenticated')
    })

    it('clears a previous error', () => {
      useAuthStore.setState({ error: 'previous error', status: 'error' })
      applySession()
      expect(useAuthStore.getState().error).toBeNull()
    })

    it('refuses an expired session', () => {
      applySession(-60)
      const state = useAuthStore.getState()
      expect(state.status).toBe('error')
      expect(state.error).toBe('Session is expired')
    })
  })

  describe('logout', () => {
    it('clears all auth state', () => {
      applySession()
      useAuthStore.getState().logout()
      const state = useAuthStore.getState()
      expect(state.status).toBe('unauthenticated')
      expect(state.user).toBeNull()
      expect(state.expiresAt).toBeNull()
      expect(state.error).toBeNull()
    })

    it('clears the stored permissions and logo caches', async () => {
      const { clearAllStoredPermissions } = await import('@/lib/permission-storage')
      const { clearAllLogoCaches } = await import('@/lib/logo-storage')
      applySession()
      useAuthStore.getState().logout()
      expect(clearAllStoredPermissions).toHaveBeenCalled()
      expect(clearAllLogoCaches).toHaveBeenCalled()
    })
  })

  describe('clearAuth', () => {
    it('resets all state to initial values', () => {
      applySession()
      useAuthStore.getState().clearAuth()
      const state = useAuthStore.getState()
      expect(state.status).toBe('unauthenticated')
      expect(state.user).toBeNull()
      expect(state.expiresAt).toBeNull()
      expect(state.error).toBeNull()
    })

    it('clears the stored permissions and logo caches', async () => {
      const { clearAllStoredPermissions } = await import('@/lib/permission-storage')
      const { clearAllLogoCaches } = await import('@/lib/logo-storage')
      useAuthStore.getState().clearAuth()
      expect(clearAllStoredPermissions).toHaveBeenCalled()
      expect(clearAllLogoCaches).toHaveBeenCalled()
    })
  })

  describe('setError / clearError', () => {
    it('sets and clears the error without touching the session', () => {
      applySession()
      useAuthStore.getState().setError('Transient error')
      expect(useAuthStore.getState().status).toBe('error')
      useAuthStore.getState().clearError()
      expect(useAuthStore.getState().error).toBeNull()
      expect(useAuthStore.getState().user?.id).toBe('user-123')
    })
  })

  describe('isAuthenticated', () => {
    it('is true with an unexpired session', () => {
      applySession()
      expect(useAuthStore.getState().isAuthenticated()).toBe(true)
    })

    it('is false when not signed in, after logout and after clearAuth', () => {
      expect(useAuthStore.getState().isAuthenticated()).toBe(false)
      applySession()
      useAuthStore.getState().logout()
      expect(useAuthStore.getState().isAuthenticated()).toBe(false)
      applySession()
      useAuthStore.getState().clearAuth()
      expect(useAuthStore.getState().isAuthenticated()).toBe(false)
    })

    it('is false once the expiry has passed', () => {
      applySession()
      useAuthStore.setState({ expiresAt: Date.now() - 1000 })
      expect(useAuthStore.getState().isAuthenticated()).toBe(false)
    })
  })

  describe('isTokenExpiring / getTimeUntilExpiry', () => {
    it('is expiring within 5 minutes', () => {
      applySession(240)
      expect(useAuthStore.getState().isTokenExpiring()).toBe(true)
    })

    it('is not expiring with more than 5 minutes left', () => {
      applySession(3600)
      expect(useAuthStore.getState().isTokenExpiring()).toBe(false)
      const left = useAuthStore.getState().getTimeUntilExpiry()
      expect(left).toBeGreaterThan(3590)
      expect(left).toBeLessThanOrEqual(3600)
    })

    it('reports nothing without a session', () => {
      expect(useAuthStore.getState().isTokenExpiring()).toBe(false)
      expect(useAuthStore.getState().getTimeUntilExpiry()).toBe(0)
    })
  })
})

// ============================================
// SIGN-IN / SIGN-OUT TARGETS
// ============================================

describe('loginPageUrl', () => {
  beforeEach(() => {
    window.history.replaceState(null, '', '/findings?severity=critical')
  })

  it('sends the user to /login (there is no /auth/login route)', () => {
    expect(loginPageUrl('/assets')).toBe('/login?redirect=%2Fassets')
  })

  it('returns the user to the page they were on by default', () => {
    expect(loginPageUrl()).toBe('/login?redirect=%2Ffindings%3Fseverity%3Dcritical')
  })

  it('a step-up re-sign-in names the organization and asks for re-authentication', () => {
    expect(loginPageUrl('/settings', { org: 'acme' })).toBe(
      '/login?redirect=%2Fsettings&org=acme&reauth=1'
    )
    expect(loginPageUrl('/settings', {})).toBe('/login?redirect=%2Fsettings&reauth=1')
  })

  it('adds no redirect for the home page or the login page itself', () => {
    expect(loginPageUrl('/')).toBe('/login')
    expect(loginPageUrl('/login?redirect=%2Fx')).toBe('/login')
  })
})

describe('logout', () => {
  it('signs out through the one sign-out of the app', () => {
    useAuthStore.getState().logout('/login')
    expect(signOutOrSay).toHaveBeenCalledWith('/login', expect.any(Function))
  })

  it('does not pass an external post-logout target through', () => {
    useAuthStore.getState().logout('https://evil.example/')
    expect(signOutOrSay).toHaveBeenLastCalledWith('/login', expect.any(Function))
  })
})
