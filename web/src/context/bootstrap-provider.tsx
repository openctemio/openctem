/**
 * Bootstrap Provider
 *
 * Fetches all initial data needed after login in a single API call.
 * This reduces API calls from 4+ to 1, improving initial load time.
 *
 * The provider fetches:
 * - permissions: User permissions (used by PermissionProvider)
 * - subscription: Tenant subscription data
 * - modules: Tenant enabled modules
 * - dashboard: Dashboard statistics (if user has permission)
 *
 * Other providers and hooks can read from this context to avoid duplicate fetches.
 */

'use client'

import * as React from 'react'
import { ServerCrash, Loader2, Ban } from 'lucide-react'
import { mutate as globalMutate } from '@/lib/swr-mutate'
import { get } from '@/lib/api/client'
import { devLog } from '@/lib/logger'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { signOutOrSay } from '@/lib/sign-out'
import { useAuthStore } from '@/stores/auth-store'
import { useTenant } from './tenant-provider'
import type { TenantModulesResponse } from '@/features/integrations/api/use-tenant-modules'
import type { RiskLevelThresholds } from '@/features/shared/types/common.types'
import { CONTINUE_PATH } from '@/lib/middleware/config'
import { navigateAfterSessionChange } from '@/lib/session-navigation'
import { seedSessionCache, type BootstrapSessionData } from './bootstrap-session'

// ============================================
// TYPES
// ============================================

export interface BootstrapPermissions {
  list: string[]
  version: number
}

// NOTE: Dashboard stats are NOT included in bootstrap to reduce query load.
// Dashboard should be fetched separately via /api/v1/dashboard/stats when needed.
export interface BootstrapData extends BootstrapSessionData {
  permissions: BootstrapPermissions
  modules?: TenantModulesResponse
  risk_levels?: RiskLevelThresholds
}

export interface BootstrapContextValue {
  /** Full bootstrap data */
  data: BootstrapData | null
  /** Loading state */
  isLoading: boolean
  /** Error state */
  error: Error | null
  /** Whether bootstrap has been fetched at least once */
  isBootstrapped: boolean
  /** Refresh bootstrap data */
  refresh: () => Promise<void>
  /**
   * Re-read only the organization's modules (after a toggle here or a
   * `module.updated` event), without the loading state of a full refresh, so
   * the sidebar and the route guard follow at once.
   */
  refreshModules: () => Promise<void>
}

// ============================================
// CONTEXT
// ============================================

export const BootstrapContext = React.createContext<BootstrapContextValue | null>(null)

// ============================================
// PROVIDER
// ============================================

interface BootstrapProviderProps {
  children: React.ReactNode
}

export function BootstrapProvider({ children }: BootstrapProviderProps) {
  const { currentTenant } = useTenant()
  const tenantId = currentTenant?.id

  const [data, setData] = React.useState<BootstrapData | null>(null)
  // Start with isLoading = true always to prevent flash of error/access-denied
  // during the initial bootstrap fetch. It will be set to false once bootstrap
  // completes or when there's no tenantId to bootstrap.
  const [isLoading, setIsLoading] = React.useState(true)
  const [error, setError] = React.useState<Error | null>(null)
  const [isBootstrapped, setIsBootstrapped] = React.useState(false)
  const [fetchedTenantId, setFetchedTenantId] = React.useState<string | null>(null)

  // Track previous tenant to detect switches
  const previousTenantIdRef = React.useRef<string | null>(null)

  // Fetch bootstrap data — retries once on first failure (typically a token-refresh
  // race right after login/select-tenant). Uses a non-recursive for-loop so the
  // callback never references itself by name (React Compiler TDZ rule).
  const fetchBootstrap = React.useCallback(async () => {
    if (!tenantId) {
      setData(null)
      setIsBootstrapped(false)
      setFetchedTenantId(null)
      return
    }

    setIsLoading(true)
    setError(null)

    const maxAttempts = 2
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      try {
        const result = await get<BootstrapData>('/api/v1/me/bootstrap')

        // Prevent race conditions: ignore response if tenant changed while fetching
        if (previousTenantIdRef.current !== tenantId) return

        // Profile, organizations and badge counts go into the cache of the
        // endpoints they replace before anything that reads them is released.
        await seedSessionCache(result)
        if (previousTenantIdRef.current !== tenantId) return

        setData(result)
        setFetchedTenantId(tenantId)
        setIsBootstrapped(true)

        devLog.log('[BootstrapProvider] Fetched bootstrap data', {
          permissions: result.permissions?.list?.length,
          hasModules: !!result.modules,
        })
        if (previousTenantIdRef.current === tenantId) {
          setIsLoading(false)
        }
        return
      } catch (err) {
        if (previousTenantIdRef.current !== tenantId) return

        devLog.error('[BootstrapProvider] Failed to fetch bootstrap:', err)

        if (attempt < maxAttempts) {
          devLog.log('[BootstrapProvider] Retrying bootstrap fetch...')
          // Wait briefly for token refresh to settle
          await new Promise((resolve) => setTimeout(resolve, 1500))
          if (previousTenantIdRef.current !== tenantId) return
          continue
        }

        setError(err instanceof Error ? err : new Error('Failed to fetch bootstrap'))
        // Minimal data on final failure so the app can still function
        setData({ permissions: { list: [], version: 0 } })
        setFetchedTenantId(tenantId)
        setIsBootstrapped(true) // mark bootstrapped even on error to stop infinite retry
        if (previousTenantIdRef.current === tenantId) {
          setIsLoading(false)
        }
      }
    }
  }, [tenantId])

  // Refs sync with state for the stale-data guard below — kept off the main effect's
  // dep array so it doesn't re-fire when fetchedTenantId/isBootstrapped change. Refs
  // assigned inside dedicated effects (React Compiler refs rule).
  const fetchedTenantIdRef = React.useRef<string | null>(fetchedTenantId)
  React.useEffect(() => {
    fetchedTenantIdRef.current = fetchedTenantId
  }, [fetchedTenantId])

  const isBootstrappedRef = React.useRef(isBootstrapped)
  React.useEffect(() => {
    isBootstrappedRef.current = isBootstrapped
  }, [isBootstrapped])

  // Fetch on tenant change
  React.useEffect(() => {
    if (!tenantId) {
      // Don't reset if we previously had a tenant OR if we already have data.
      // This handles transient null during component remount / forward navigation
      // where TenantProvider hasn't set currentTenant from cookie yet.
      if (previousTenantIdRef.current || isBootstrappedRef.current || fetchedTenantIdRef.current) {
        return
      }
      setData(null)
      setIsBootstrapped(false)
      setFetchedTenantId(null)
      setIsLoading(false)
      previousTenantIdRef.current = null
      return
    }

    // Skip if same tenant (already fetched or fetching)
    if (previousTenantIdRef.current === tenantId) {
      return
    }

    // Reset bootstrap state IMMEDIATELY when tenant changes
    // This prevents RouteGuard from evaluating stale permissions/modules
    // while the new tenant's data is being fetched
    setIsBootstrapped(false)
    setIsLoading(true)
    previousTenantIdRef.current = tenantId
    fetchBootstrap()
  }, [tenantId, fetchBootstrap])

  // Refresh function
  const refresh = React.useCallback(async () => {
    await fetchBootstrap()
  }, [fetchBootstrap])

  const refreshModules = React.useCallback(async () => {
    if (!tenantId) return
    try {
      const modules = await get<TenantModulesResponse>('/api/v1/me/modules')
      // A tenant switch while reading: the new tenant's bootstrap wins.
      if (previousTenantIdRef.current !== tenantId) return
      setData((prev) => (prev ? { ...prev, modules } : prev))
      await globalMutate('/api/v1/me/modules', modules, { revalidate: false })
    } catch (err) {
      // Keep the current set; the next toggle event or bootstrap catches up.
      devLog.error('[BootstrapProvider] Failed to refresh modules:', err)
    }
  }, [tenantId])

  const value = React.useMemo<BootstrapContextValue>(() => {
    // Synchronize context instantly with currentTenant to prevent stale data
    // leaking during the React render cycle before useEffect runs.
    const isStale = tenantId ? fetchedTenantId !== tenantId : false

    return {
      data: isStale ? null : data,
      isLoading: isLoading || isStale,
      error: isStale ? null : error,
      isBootstrapped: isStale ? false : isBootstrapped,
      refresh,
      refreshModules,
    }
  }, [data, isLoading, error, isBootstrapped, fetchedTenantId, tenantId, refresh, refreshModules])

  return <BootstrapContext.Provider value={value}>{children}</BootstrapContext.Provider>
}

// ============================================
// GATE
// ============================================

/**
 * Full-screen "can't reach the server" state with a Retry button.
 *
 * Why this exists: when /me/bootstrap fails (server 5xx / network / API down),
 * the provider degrades to EMPTY permissions. Without this gate every route
 * then renders "Access Denied — missing permission", which is a lie: the real
 * problem is the backend, not the user's roles. (This masqueraded as a
 * permissions bug during a real outage.) The gate turns a backend failure into
 * an honest, actionable message.
 */
/** The round icon mark at the top of a full-screen stop notice. */
function ScreenMark({ children }: { children: React.ReactNode }) {
  return (
    <div
      className="bg-destructive/10 text-destructive flex h-14 w-14 items-center justify-center rounded-full" // label-ok: an icon mark, not label text
    >
      {children}
    </div>
  )
}

/** How long to wait before retrying on our own after the server said "slow down". */
export const RATE_LIMIT_RETRY_MS = 15_000

export function ConnectionErrorScreen({
  retrying,
  onRetry,
  rateLimited = false,
}: {
  retrying: boolean
  onRetry: () => void
  /** The server answered 429: it is reachable, it asked us to wait. */
  rateLimited?: boolean
}) {
  const { t } = useTranslation()
  // A rate limit clears by itself: try again once after a pause, so the
  // person is not stuck on an error page for a busy server.
  React.useEffect(() => {
    if (!rateLimited || retrying) return
    const timer = window.setTimeout(onRetry, RATE_LIMIT_RETRY_MS)
    return () => window.clearTimeout(timer)
  }, [rateLimited, retrying, onRetry])

  return (
    <main className="flex min-h-svh flex-col items-center justify-center gap-4 p-6 text-center">
      <ScreenMark>
        <ServerCrash className="h-7 w-7" aria-hidden />
      </ScreenMark>
      <div className="space-y-1">
        <h1 className="text-page">
          {rateLimited
            ? t('common.bootstrap.busyTitle', 'The server is busy')
            : t('common.bootstrap.unreachableTitle', 'Can’t reach the server')}
        </h1>
        <p className="text-muted-foreground max-w-sm text-sm">
          {rateLimited
            ? t(
                'common.bootstrap.busyBody',
                'It asked us to slow down. We try again in a few seconds, or retry now.'
              )
            : t(
                'common.bootstrap.unreachableBody',
                'We couldn’t load your workspace. This is usually a temporary connection or server problem. Your account is fine.'
              )}
        </p>
      </div>
      <Button onClick={onRetry} disabled={retrying}>
        {retrying ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : null}
        {retrying
          ? t('common.bootstrap.retrying', 'Retrying…')
          : t('common.bootstrap.retry', 'Retry')}
      </Button>
    </main>
  )
}

/**
 * The organization was suspended while the person was signed in. Retrying can
 * never help, so this says what happened (the same words as the sign-in page)
 * and offers the person's other organizations, their account settings and
 * sign out, instead of "can't reach the server".
 */
export function OrganizationSuspendedScreen() {
  const { t } = useTranslation()
  return (
    <OrganizationClosedScreen
      title={t('auth.organizationSuspended.title', 'Organization suspended')}
      message={t(
        'auth.organizationSuspended.message',
        'This organization is suspended. Ask one of its owners; if you own it, contact support.'
      )}
    />
  )
}

/**
 * The person is not an active member of the organization of this session any
 * more: they left, were removed, or their membership is suspended. Retrying
 * cannot help.
 */
export function OrganizationLeftScreen() {
  const { t } = useTranslation()
  return (
    <OrganizationClosedScreen
      title={t('auth.organizationLeft.title', 'You lost access to this organization')}
      message={t(
        'auth.organizationLeft.message',
        'You left it, or an administrator removed or suspended your access.'
      )}
    />
  )
}

/** An organization that cannot be opened: the ways on, and sign-out. */
function OrganizationClosedScreen({ title, message }: { title: string; message: string }) {
  const { t } = useTranslation()
  const clearAuth = useAuthStore((s) => s.clearAuth)
  const [pending, setPending] = React.useState(false)
  const signOut = () => {
    setPending(true)
    void signOutOrSay('/login', clearAuth).then((done) => {
      if (!done) setPending(false)
    })
  }
  return (
    <main className="flex min-h-svh flex-col items-center justify-center gap-4 p-6 text-center">
      <ScreenMark>
        <Ban className="h-7 w-7" aria-hidden />
      </ScreenMark>
      <div className="space-y-1">
        <h1 className="text-page">{title}</h1>
        <p className="text-muted-foreground max-w-sm text-sm">{message}</p>
      </div>
      {/* The person's other organizations and their own account stay
          reachable. /auth/continue drops this organization from the session
          and lands where the memberships say (another organization, the
          picker, or the account space). Full page loads, so nothing of the
          closed organization's shell stays mounted. */}
      <div className="flex flex-wrap items-center justify-center gap-2">
        <Button asChild>
          <a href="/auth/continue">
            {t('auth.organizationSuspended.otherOrgs', 'Open another organization')}
          </a>
        </Button>
        <Button asChild variant="outline">
          <a href="/auth/continue?next=%2Faccount">
            {t('auth.organizationSuspended.account', 'Account settings')}
          </a>
        </Button>
        <Button variant="ghost" onClick={signOut} disabled={pending}>
          {pending ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : null}
          {t('auth.welcome.signOut', 'Sign out')}
        </Button>
      </div>
    </main>
  )
}

const CLOSED_LEFT_AT = 'openctem.closed-organization-left-at'
/** Within this time the screen stays instead of leaving again (no loop). */
const CLOSED_LEAVE_AGAIN_MS = 60_000

/**
 * The open organization is closed: goes on to where the memberships say, as
 * a sign-in does. An identity provider signs a person straight into its
 * organization, so without this an owner whose organization waits for its
 * deletion ended on the screen above and never saw the way to cancel it.
 */
function leaveClosedOrganization(): void {
  try {
    const last = Number(window.sessionStorage.getItem(CLOSED_LEFT_AT))
    if (Date.now() - last < CLOSED_LEAVE_AGAIN_MS) return
    window.sessionStorage.setItem(CLOSED_LEFT_AT, String(Date.now()))
  } catch {
    // Without storage a loop could not be stopped: the screen's links remain.
    return
  }
  navigateAfterSessionChange(CONTINUE_PATH, { replace: true })
}

/**
 * Blocks the app shell when bootstrap has definitively failed, so a backend
 * outage never surfaces as a permissions error. A successful-but-empty
 * permission set is NOT an error and passes through untouched.
 */
export function BootstrapGate({ children }: { children: React.ReactNode }) {
  const { error, isBootstrapped, isLoading, refresh } = useBootstrapContext()
  const [retrying, setRetrying] = React.useState(false)
  // Stable, so the rate-limit auto-retry timer is not reset on every render.
  const retry = React.useCallback(() => {
    setRetrying(true)
    void Promise.resolve(refresh()).finally(() => setRetrying(false))
  }, [refresh])

  const failed = !!error && isBootstrapped && !isLoading
  const closed = failed && (error as { code?: string }).code === 'ORGANIZATION_SUSPENDED'
  React.useEffect(() => {
    if (closed) leaveClosedOrganization()
  }, [closed])

  if (failed) {
    if (closed) {
      return <OrganizationSuspendedScreen />
    }
    if ((error as { code?: string }).code === 'ORGANIZATION_ACCESS_DENIED') {
      return <OrganizationLeftScreen />
    }
    return (
      <ConnectionErrorScreen
        rateLimited={(error as { statusCode?: number }).statusCode === 429}
        retrying={retrying}
        onRetry={retry}
      />
    )
  }
  return <>{children}</>
}

// ============================================
// HOOKS
// ============================================

/**
 * Hook to access bootstrap context (throws if outside provider)
 */
export function useBootstrapContext() {
  const context = React.useContext(BootstrapContext)
  if (!context) {
    throw new Error('useBootstrapContext must be used within a BootstrapProvider')
  }
  return context
}

/**
 * Default context value for when outside BootstrapProvider
 */
const defaultContextValue: BootstrapContextValue = {
  data: null,
  isLoading: false,
  error: null,
  isBootstrapped: false,
  refresh: async () => {},
  refreshModules: async () => {},
}

/**
 * The bootstrap context, or null outside a BootstrapProvider (admin console,
 * auth pages). Lets a hook tell "no provider" apart from "not loaded yet".
 */
export function useBootstrapContextOptional(): BootstrapContextValue | null {
  return React.useContext(BootstrapContext)
}

/**
 * True while the app shell is loading the session bootstrap. A hook whose data
 * the bootstrap carries (see bootstrap-session.ts) waits for it instead of
 * sending its own request in parallel. Outside the shell it is always false.
 */
export function useBootstrapPending(): boolean {
  const context = React.useContext(BootstrapContext)
  return context !== null && context.isLoading
}

/**
 * Safe hook that returns default value when outside provider
 */
export function useBootstrapContextSafe(): BootstrapContextValue {
  const context = React.useContext(BootstrapContext)
  return context ?? defaultContextValue
}

// ============================================
// HELPER HOOKS
// ============================================

/**
 * Get permissions from bootstrap
 */
export function useBootstrapPermissions() {
  const { data, isLoading, isBootstrapped } = useBootstrapContext()

  return {
    permissions: data?.permissions?.list || [],
    version: data?.permissions?.version || 0,
    isLoading,
    isBootstrapped,
  }
}

const NO_READ_ONLY_MODULES: Record<string, string> = {}

/**
 * Get modules from bootstrap
 */
export function useBootstrapModules() {
  const { data, isLoading } = useBootstrapContext()

  const hasModule = React.useCallback(
    (moduleId: string) => data?.modules?.module_ids?.includes(moduleId) || false,
    [data?.modules?.module_ids]
  )

  return {
    moduleIds: data?.modules?.module_ids || [],
    modules: data?.modules?.modules || [],
    // No eventTypes here: the bootstrap payload declared an `event_types` field
    // the api never populated, so this was always []. The notification
    // event-type catalog comes from `useTenantEventTypes()`.
    comingSoonModuleIds: data?.modules?.coming_soon_module_ids || [],
    betaModuleIds: data?.modules?.beta_module_ids || [],
    notEntitledModuleIds: data?.modules?.not_entitled_module_ids || [],
    readOnlyModules: data?.modules?.read_only_modules ?? NO_READ_ONLY_MODULES,
    hasModule,
    isLoading,
  }
}

/**
 * Get risk level thresholds from bootstrap
 */
export function useBootstrapRiskLevels() {
  const { data, isLoading } = useBootstrapContext()

  return {
    riskLevels: data?.risk_levels || null,
    isLoading,
  }
}

// NOTE: useBootstrapDashboard has been removed.
// Dashboard stats should be fetched separately via useDashboardStats() hook
// to reduce initial bootstrap query load.
