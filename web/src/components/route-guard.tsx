/**
 * Route Guard Component
 *
 * Protects routes based on tenant's module access and user permissions.
 * Shows "Access Denied" page when user doesn't have required access.
 *
 * Access Control Layers (checked in order):
 * 1. Module (Licensing) - Does tenant's plan include this module?
 * 2. Permission (RBAC) - Does user have the required permission?
 *
 * IMPORTANT: This component uses the same access control logic as the sidebar
 * filtering (useFilteredSidebarData) to ensure consistency:
 * - There is no Owner/Admin bypass: an owner of an organization that switched a
 *   module off, or is not entitled to it, gets the same "not available" page
 *   (the API answers 403 MODULE_NOT_ENABLED to them too)
 * - Permissions come from the API; a role without the permission is refused
 *
 * @example
 * ```tsx
 * // In layout.tsx
 * <RouteGuard>
 *   {children}
 * </RouteGuard>
 * ```
 */

'use client'

import { useTranslation } from '@/context/i18n-provider'
import * as React from 'react'
import Link from '@/components/link'
import { usePathname, useRouter } from 'next/navigation'
import { ArrowLeft, Home, Settings, Lock } from 'lucide-react'
import { usePermissions } from '@/lib/permissions/hooks'
import { Permission } from '@/lib/permissions/constants'
import { useBootstrapModules, useBootstrapContextSafe } from '@/context/bootstrap-provider'
import {
  matchRoutePermission,
  routeAllowed,
  routePermissionsList,
} from '@/config/route-permissions'
import { Button } from '@/components/ui/button'
import { AccessNotice } from '@/features/shared/components/access-notice'
import { PageStack } from '@/features/shared/components/page-stack'
import { activeSettingsItem } from '@/config/settings-nav'
import { MainRegion } from '@/components/layout/main'
import { takeSwitchLanding } from '@/components/layout/tenant-epoch-boundary'
import { formatDate as localeFormatDate } from '@/lib/app-locale'

interface RouteGuardProps {
  children: React.ReactNode
}

type AccessDeniedReason = 'module' | 'permission'

/**
 * RouteGuard Component
 *
 * Wraps children and checks if user has access to current route.
 * Checks both module access (licensing) and permission (RBAC).
 *
 * IMPORTANT: No Owner/Admin bypass! Permissions from API are the source of truth.
 * Owner role has 215 permissions, Admin has 213 - all defined in database.
 * This ensures RBAC is properly enforced for all users.
 *
 * If not, shows an "Access Denied" page.
 */
export function RouteGuard({ children }: RouteGuardProps) {
  const pathname = usePathname()
  // Use the same permission hook as sidebar for consistency
  const { can, isLoading: permissionsLoading } = usePermissions()
  const {
    moduleIds,
    notEntitledModuleIds,
    readOnlyModules,
    isLoading: modulesLoading,
  } = useBootstrapModules()
  const { isBootstrapped } = useBootstrapContextSafe()

  // Ensure permission sync has fully settled during tenant switches
  // We mirror TenantGate by only waiting for isBootstrapped to avoid 60s race conditions
  const isDataReady = isBootstrapped

  // Find the route permission config for current pathname
  const routeConfig = React.useMemo(() => {
    return matchRoutePermission(pathname)
  }, [pathname])

  /**
   * Check module access
   * Returns true if module is in tenant's plan or no module required
   */
  const hasModuleAccess = React.useCallback(
    (moduleId: string): boolean => {
      // If moduleIds has data, use it (source of truth from API)
      if (moduleIds.length > 0) {
        return moduleIds.includes(moduleId)
      }

      // moduleIds is empty - could be:
      // 1. Bootstrap not finished yet (handled by isLoading check above)
      // 2. API returned empty - fail-closed for security
      // Backend will still enforce authorization
      return false
    },
    [moduleIds]
  )

  // Check access - returns { hasAccess, deniedReason }
  const accessCheck = React.useMemo(() => {
    // If no route config, allow access (public route within dashboard)
    if (!routeConfig) {
      return { hasAccess: true, deniedReason: null }
    }

    // Layer 1: Check module access (Licensing)
    if (routeConfig.module) {
      if (!hasModuleAccess(routeConfig.module)) {
        // The API filters the module list by the user's permissions, so a
        // missing module also means "you may not use this", not only "not
        // available for this organization". Without the route's permission,
        // say so instead of telling the user the feature is unavailable.
        const reason: AccessDeniedReason = routeAllowed(routeConfig, can) ? 'module' : 'permission'
        return { hasAccess: false, deniedReason: reason }
      }
    }

    // Layer 2: Check permission (RBAC)
    // Permissions are source of truth from API - no bypass
    if (!routeAllowed(routeConfig, can)) {
      return { hasAccess: false, deniedReason: 'permission' as AccessDeniedReason }
    }

    return { hasAccess: true, deniedReason: null }
  }, [routeConfig, can, hasModuleAccess])

  // Whether access was decided once for this organization. Until then an
  // unprotected route renders at once and a protected one waits: rendering its
  // page before the check let it fire reads the person may not make (403s,
  // each a refused-action audit row) and flash its content before the notice.
  // After that, a background refresh (permissions changed, a module switched)
  // keeps the page mounted so a half-filled form is not lost; the check runs
  // again when the refresh lands.
  const loading = !isDataReady || permissionsLoading || modulesLoading
  const [decidedOnce, setDecidedOnce] = React.useState(false)
  React.useEffect(() => {
    if (!isDataReady) setDecidedOnce(false)
    else if (!loading) setDecidedOnce(true)
  }, [isDataReady, loading])

  // Just switched organization and the new one does not grant this section:
  // go to the dashboard instead of showing an access notice for a page the
  // person did not ask for.
  const router = useRouter()
  const deniedAfterSwitch = !loading && !accessCheck.hasAccess && !!routeConfig && pathname !== '/'
  React.useEffect(() => {
    if (loading) return
    if (takeSwitchLanding(pathname) && deniedAfterSwitch) router.replace('/')
  }, [loading, deniedAfterSwitch, pathname, router])

  // Someone without dashboards (a fixer) starts on their own work, not on an
  // access notice.
  const landOnMyWork =
    !loading &&
    pathname === '/' &&
    !can(Permission.DashboardRead) &&
    can(Permission.FindingsRead) &&
    moduleIds.includes('findings')
  React.useEffect(() => {
    if (landOnMyWork) router.replace('/my-work')
  }, [landOnMyWork, router])

  if (loading) {
    if (!routeConfig || (isDataReady && decidedOnce)) return <>{children}</>
    return <MainRegion aria-busy="true" className="flex-1" data-route-checking="" />
  }

  if (landOnMyWork) return <MainRegion aria-busy="true" className="flex-1" />

  if (!accessCheck.hasAccess && routeConfig) {
    return (
      <AccessDenied
        reason={accessCheck.deniedReason!}
        permissions={routePermissionsList(routeConfig)}
        canManageModules={can(Permission.TeamUpdate)}
        notAvailable={!!routeConfig.module && notEntitledModuleIds.includes(routeConfig.module)}
      />
    )
  }

  // A module the organization lost recently is read-only until its grace ends:
  // the page renders, and says why saving is refused.
  const readOnlyUntil = routeConfig?.module ? readOnlyModules?.[routeConfig.module] : undefined
  if (readOnlyUntil) {
    return (
      <>
        <ReadOnlyModuleBanner until={readOnlyUntil} />
        {children}
      </>
    )
  }

  // User has access - render children
  return <>{children}</>
}

/** Formats an RFC 3339 instant as a date, or returns it as is. */
function formatDate(value: string): string {
  const d = new Date(value)
  return Number.isNaN(d.getTime())
    ? value
    : localeFormatDate(d, { year: 'numeric', month: 'short', day: 'numeric' })
}

/**
 * Shown above a module's pages while the module is in read-only grace: it is
 * no longer available for the organization, data can still be read and
 * exported, changes are refused.
 */
export function ReadOnlyModuleBanner({ until }: { until: string }) {
  const { t } = useTranslation()
  return (
    <div
      role="status"
      className="flex items-start gap-2 border-b border-warning/30 bg-warning/10 px-4 py-2 text-sm"
    >
      <Lock className="mt-0.5 h-4 w-4 shrink-0 text-warning" aria-hidden />
      <p>
        <span className="font-medium">
          {t('limits.banner.readOnlyUntil', 'Read-only until {date}.', { date: formatDate(until) })}
        </span>{' '}
        <span className="text-muted-foreground">
          {t(
            'limits.banner.readOnlyBody',
            'This feature is no longer available for this organization. You can still view and export its data; changes are turned off. Contact the administrator of this installation to keep it.'
          )}
        </span>
      </p>
    </div>
  )
}

/**
 * Access denied page: the shared AccessNotice in the page frame (main
 * landmark, PageStack), so a refused page reads like a refused read inside a
 * page. It names the page (its settings title when it has one), the
 * permission or module, which built-in roles hold the permission and who can
 * grant it, with a way back.
 */
interface AccessDeniedProps {
  reason: AccessDeniedReason
  /** The permissions that would open the page (any one is enough). */
  permissions: string[]
  /** Whether the user may switch modules on (Settings > Modules). */
  canManageModules?: boolean
  /** The module is not available for the organization (not just switched off). */
  notAvailable?: boolean
}

function AccessDenied({
  reason,
  permissions,
  canManageModules = false,
  notAvailable = false,
}: AccessDeniedProps) {
  const { t } = useTranslation()
  const pathname = usePathname()
  const router = useRouter()
  const item = activeSettingsItem(pathname)
  const isModuleDenied = reason === 'module'
  // A settings page is named as the page it is, so "You do not have access to
  // the "General" settings page", not to a lone lower-cased word.
  const pageTitle = item
    ? t('common.access.settingsPage', 'the "{title}" settings page', {
        title: t(`settings.item.${item.id}`, item.title),
      })
    : isModuleDenied
      ? t('common.access.thisFeature', 'This feature')
      : t('common.access.thisPage', 'this page')
  const handleGoBack = () => {
    if (typeof window !== 'undefined' && window.history.length > 1) router.back()
    else router.push('/')
  }

  const canTurnOn = isModuleDenied && !notAvailable && canManageModules
  const kind = !isModuleDenied ? 'no_access' : notAvailable ? 'module_unavailable' : 'module_off'
  const hint = !isModuleDenied
    ? undefined
    : notAvailable
      ? undefined
      : canManageModules
        ? t('common.access.moduleTurnOn', 'You can turn it on in Settings, Modules.')
        : t('common.access.moduleAsk', 'Ask an administrator of your organization to turn it on.')

  return (
    <MainRegion className="p-4 sm:p-6" data-route-denied="">
      <PageStack width="form">
        <AccessNotice
          kind={kind}
          title={pageTitle}
          details={
            isModuleDenied
              ? undefined
              : permissions.length > 1
                ? { any_of: permissions }
                : { missing_permissions: permissions }
          }
          hint={hint}
          actions={
            <>
              <Button variant="outline" size="sm" onClick={handleGoBack}>
                <ArrowLeft className="h-4 w-4" aria-hidden />
                {t('common.goBack', 'Go back')}
              </Button>
              {canTurnOn ? (
                <Button size="sm" asChild>
                  <Link href="/settings/modules">
                    <Settings className="h-4 w-4" aria-hidden />
                    {t('common.access.manageModules', 'Manage modules')}
                  </Link>
                </Button>
              ) : (
                <Button size="sm" variant="outline" asChild>
                  <Link href="/">
                    <Home className="h-4 w-4" aria-hidden />
                    {t('common.access.toDashboard', 'Go to the dashboard')}
                  </Link>
                </Button>
              )}
            </>
          }
        />
      </PageStack>
    </MainRegion>
  )
}

export default RouteGuard
