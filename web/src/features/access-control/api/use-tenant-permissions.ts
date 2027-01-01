'use client'

/**
 * Tenant Permission Modules Hook
 *
 * Returns permission modules filtered by tenant's enabled modules.
 * This ensures that roles UI only shows permissions for features
 * the tenant has access to based on their enabled modules.
 *
 * For example, a tenant without the findings module won't see Findings
 * permissions since they don't have access to that module.
 */

import { useMemo } from 'react'
import { ADMIN_ONLY_PERMISSIONS } from '@/lib/permissions/constants'
import { usePermissionModules } from './use-roles'
import { useTenantModules } from '@/features/integrations/api/use-tenant-modules'
import { AI_MODULE_ID, keepAIPermissions } from '../lib/ai-permissions'
import { useTranslation } from '@/context/i18n-provider'
import { useModuleText } from '@/features/organization/components/module-settings/use-module-text'
// Note: PermissionModule is re-exported from usePermissionModules, no need to import here

/**
 * Whether a permission module is on for the organization. The modules come
 * from GET /api/v1/permissions/modules, whose ids are the real catalog module
 * ids (every active permission belongs to an active module), so they compare
 * directly with the organization's enabled module ids.
 */
function isModuleAvailable(moduleId: string, enabledModuleIds: string[]): boolean {
  return enabledModuleIds.includes(moduleId)
}

/**
 * Hook to get permission modules filtered by tenant's subscription
 *
 * @param filterByPlan - If true, filters modules by tenant's plan. Default: true
 * @param options.enabled - false reads nothing (a sheet nobody has opened)
 * @returns Filtered permission modules and loading states
 *
 * @example
 * ```tsx
 * function PermissionPicker() {
 *   const { modules, isLoading } = useTenantPermissionModules();
 *   // modules only includes permissions for tenant's enabled features
 * }
 * ```
 */
export function useTenantPermissionModules(
  filterByPlan: boolean = true,
  {
    forCustomRole = false,
    enabled = true,
    heldPermissions,
  }: {
    forCustomRole?: boolean
    enabled?: boolean
    /** The role's own permissions: AI ones stay listed with the AI module off. */
    heldPermissions?: readonly string[]
  } = {}
) {
  const { t } = useTranslation()
  const {
    modules: rawModules,
    isLoading: modulesLoading,
    error: modulesError,
  } = usePermissionModules(enabled)
  // Module names come from the API in English; show (and search) them in the
  // reader's language.
  const { name: moduleName, description: moduleDescription } = useModuleText()
  const namedModules = useMemo(
    () =>
      rawModules.map((m) => ({
        ...m,
        // On the role pages the module is the whole "AI" group.
        name: m.id === AI_MODULE_ID ? t('org.aiRights.group', 'AI') : moduleName(m.id, m.name),
        description: moduleDescription(m.id, m.description),
      })),
    [rawModules, moduleName, moduleDescription, t]
  )
  // A custom role may not carry the admin-only permissions (settings decision
  // B1; the API refuses them), so the role editors do not offer them.
  const allModules = useMemo(
    () =>
      forCustomRole
        ? namedModules.map((m) => ({
            ...m,
            permissions: m.permissions.filter((p) => !ADMIN_ONLY_PERMISSIONS.includes(p.id)),
          }))
        : namedModules,
    [namedModules, forCustomRole]
  )
  const { moduleIds: enabledModuleIds, isLoading: tenantModulesLoading } = useTenantModules()

  const filteredModules = useMemo(() => {
    // If not filtering or tenant modules not loaded yet, return all (but still filter empty modules)
    if (!filterByPlan || tenantModulesLoading || enabledModuleIds.length === 0) {
      // Still filter out modules with no permissions
      return allModules.filter((module) => module.permissions.length > 0)
    }

    // Filter modules based on tenant's enabled modules AND has permissions
    const shown = allModules.filter(
      (module) => module.permissions.length > 0 && isModuleAvailable(module.id, enabledModuleIds)
    )
    return keepAIPermissions(shown, allModules, heldPermissions ?? [])
  }, [allModules, enabledModuleIds, filterByPlan, tenantModulesLoading, heldPermissions])

  // Calculate stats
  const totalPermissions = useMemo(() => {
    return filteredModules.reduce((sum, m) => sum + m.permissions.length, 0)
  }, [filteredModules])

  const hiddenModulesCount = allModules.length - filteredModules.length

  return {
    /** Filtered permission modules based on tenant's plan */
    modules: filteredModules,
    /** Total number of available permissions */
    totalPermissions,
    /** Number of modules hidden due to plan restrictions */
    hiddenModulesCount,
    /** All modules (unfiltered) */
    allModules,
    /** Tenant's enabled module IDs */
    enabledModuleIds,
    /** Loading state */
    isLoading: modulesLoading || tenantModulesLoading,
    /** Error if any */
    error: modulesError,
  }
}
