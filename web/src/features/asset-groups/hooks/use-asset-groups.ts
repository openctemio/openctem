/**
 * Asset Groups Hooks
 *
 * Wrapper hooks that provide data from API or mock data based on configuration.
 * This allows easy switching between mock and real API during development.
 */

'use client'

import { useMemo } from 'react'
import { toast } from 'sonner'
import { env } from '@/lib/env'
import { getErrorMessage } from '@/lib/api/error-handler'
import {
  useAssetGroupsApi,
  useAllAssetGroupsApi,
  ALL_ASSET_GROUPS_CAP,
  useAssetGroupApi,
  useGroupAssetsApi,
  useGroupFindingsApi,
  useAssetGroupStatsApi,
  useCreateAssetGroupApi,
  useUpdateAssetGroupApi,
  useDeleteAssetGroupApi,
  useAddAssetsToGroupApi,
  useRemoveAssetsFromGroupApi,
  useBulkUpdateAssetGroupsApi,
  useBulkDeleteAssetGroupsApi,
  invalidateAssetGroupsCache,
  invalidateAssetGroupsCacheAfterDelete,
  invalidateAssetGroupCache,
} from '../api'
import {
  mockAssetGroups,
  getAssetGroupById,
  getAssetsByGroupId,
  getFindingsByGroupId,
  getAssetGroupStats as getMockStats,
} from '../lib/mock-data'
import {
  transformApiAssetGroup,
  transformApiAssetGroups,
  transformApiGroupAssets,
  transformApiGroupFindings,
  transformCreateAssetGroupInput,
  transformUpdateAssetGroupInput,
} from '../lib/transformers'
import { pasteIntoGroup } from '../api/use-group-rule-api'
import { useTranslation } from '@/context/i18n-provider'
import type { AssetGroup, CreateAssetGroupInput, UpdateAssetGroupInput } from '../types'
import type { AssetGroupApiFilters, GroupAssetsApiFilters } from '../api'
import type { RatedCriticality } from '@/lib/criticality'

// ============================================
// CONFIGURATION
// ============================================

/**
 * Use real API by default, unless explicitly disabled via environment variable
 * Set NEXT_PUBLIC_USE_REAL_API=false to use mock data (for development without backend)
 */
const USE_REAL_API = env.features.useRealApi

// ============================================
// LIST HOOK
// ============================================

interface UseAssetGroupsOptions {
  filters?: AssetGroupApiFilters
  enabled?: boolean
}

interface UseAssetGroupsReturn {
  data: AssetGroup[]
  total: number
  isLoading: boolean
  isError: boolean
  error: Error | null
  mutate: () => void
}

/**
 * Hook for fetching asset groups list
 * Uses real API when enabled, falls back to mock data
 */
export function useAssetGroups(options: UseAssetGroupsOptions = {}): UseAssetGroupsReturn {
  const { filters, enabled = true } = options

  // API call (only if USE_REAL_API is true). Disabled passes null, which
  // sends nothing; undefined would fetch the whole unfiltered list.
  const apiResult = useAssetGroupsApi(USE_REAL_API && enabled ? filters : null, {
    revalidateOnFocus: false,
  })

  // Transform API data or use mock data
  const result = useMemo(() => {
    if (USE_REAL_API && enabled) {
      return {
        data: transformApiAssetGroups(apiResult.data?.data ?? []),
        total: apiResult.data?.total ?? 0,
        isLoading: apiResult.isLoading,
        isError: !!apiResult.error,
        error: apiResult.error ?? null,
        mutate: apiResult.mutate,
      }
    }

    // Use mock data
    let data = [...mockAssetGroups]

    // Apply filters to mock data
    if (filters) {
      if (filters.environments?.length) {
        data = data.filter((g) => filters.environments!.includes(g.environment))
      }
      if (filters.criticalities?.length) {
        data = data.filter((g) => filters.criticalities!.includes(g.criticality))
      }
      if (filters.business_unit) {
        data = data.filter((g) =>
          g.businessUnit?.toLowerCase().includes(filters.business_unit!.toLowerCase())
        )
      }
      if (filters.has_findings === true) {
        data = data.filter((g) => g.findingCount > 0)
      } else if (filters.has_findings === false) {
        data = data.filter((g) => g.findingCount === 0)
      }
      if (filters.min_risk_score !== undefined) {
        data = data.filter((g) => g.riskScore >= filters.min_risk_score!)
      }
      if (filters.max_risk_score !== undefined) {
        data = data.filter((g) => g.riskScore <= filters.max_risk_score!)
      }
      if (filters.search) {
        const search = filters.search.toLowerCase()
        data = data.filter(
          (g) =>
            g.name.toLowerCase().includes(search) || g.description?.toLowerCase().includes(search)
        )
      }
      if (filters.tags?.length) {
        data = data.filter((g) => g.tags?.some((tag) => filters.tags!.includes(tag)))
      }
    }

    return {
      data,
      total: data.length,
      isLoading: false,
      isError: false,
      error: null,
      mutate: () => {},
    }
  }, [apiResult.data, apiResult.isLoading, apiResult.error, apiResult.mutate, filters, enabled])

  return result
}

// ============================================
// SINGLE GROUP HOOK
// ============================================

interface UseAssetGroupReturn {
  data: AssetGroup | null
  isLoading: boolean
  isError: boolean
  error: Error | null
  mutate: () => void
}

/**
 * Hook for fetching a single asset group
 */
export function useAssetGroup(groupId: string | null): UseAssetGroupReturn {
  const apiResult = useAssetGroupApi(USE_REAL_API ? groupId : null)

  const result = useMemo(() => {
    if (USE_REAL_API) {
      return {
        data: apiResult.data ? transformApiAssetGroup(apiResult.data) : null,
        isLoading: apiResult.isLoading,
        isError: !!apiResult.error,
        error: apiResult.error ?? null,
        mutate: apiResult.mutate,
      }
    }

    // Use mock data
    const mockData = groupId ? getAssetGroupById(groupId) : null
    return {
      data: mockData ?? null,
      isLoading: false,
      isError: false,
      error: null,
      mutate: () => {},
    }
  }, [apiResult.data, apiResult.isLoading, apiResult.error, apiResult.mutate, groupId])

  return result
}

/**
 * Every group matching the filters (up to ALL_ASSET_GROUPS_CAP) for a list
 * that searches, selects and exports across all of them. `total` is the
 * server's count; `truncated` is true when more groups exist than were loaded.
 */
export function useAllAssetGroups(options: UseAssetGroupsOptions = {}) {
  const { filters, enabled = true } = options
  const apiResult = useAllAssetGroupsApi(USE_REAL_API && enabled ? filters : null, {
    revalidateOnFocus: false,
  })
  // Mock mode (development without an API) keeps the single-page mock list.
  const mock = useAssetGroups({ filters, enabled: !USE_REAL_API && enabled })
  return useMemo(() => {
    if (!USE_REAL_API) return { ...mock, truncated: false, cap: ALL_ASSET_GROUPS_CAP }
    const data = transformApiAssetGroups(apiResult.data?.data ?? [])
    const total = apiResult.data?.total ?? 0
    return {
      data,
      total,
      truncated: total > data.length,
      cap: ALL_ASSET_GROUPS_CAP,
      isLoading: apiResult.isLoading,
      isError: !!apiResult.error,
      error: apiResult.error ?? null,
      mutate: apiResult.mutate,
    }
  }, [apiResult.data, apiResult.isLoading, apiResult.error, apiResult.mutate, mock])
}

// ============================================
// GROUP ASSETS HOOK
// ============================================

interface UseGroupAssetsReturn {
  data: ReturnType<typeof getAssetsByGroupId>
  total: number
  isLoading: boolean
  isError: boolean
  mutate: () => void
}

export function useGroupAssets(
  groupId: string | null,
  filters?: GroupAssetsApiFilters
): UseGroupAssetsReturn {
  const apiResult = useGroupAssetsApi(USE_REAL_API ? groupId : null, filters)

  const result = useMemo(() => {
    if (USE_REAL_API) {
      return {
        data: transformApiGroupAssets(apiResult.data?.data ?? []),
        total: apiResult.data?.total ?? 0,
        isLoading: apiResult.isLoading,
        isError: !!apiResult.error,
        mutate: apiResult.mutate,
      }
    }

    // Use mock data
    const mockData = groupId ? getAssetsByGroupId(groupId) : []
    return {
      data: mockData,
      total: mockData.length,
      isLoading: false,
      isError: false,
      mutate: () => {},
    }
  }, [apiResult.data, apiResult.isLoading, apiResult.error, apiResult.mutate, groupId])

  return result
}

// ============================================
// GROUP FINDINGS HOOK
// ============================================

interface UseGroupFindingsReturn {
  data: ReturnType<typeof getFindingsByGroupId>
  total: number
  isLoading: boolean
  isError: boolean
  mutate: () => void
}

export function useGroupFindings(
  groupId: string | null,
  page?: number,
  perPage?: number
): UseGroupFindingsReturn {
  const apiResult = useGroupFindingsApi(USE_REAL_API ? groupId : null, page, perPage)

  const result = useMemo(() => {
    if (USE_REAL_API) {
      return {
        data: transformApiGroupFindings(apiResult.data?.data ?? []),
        total: apiResult.data?.total ?? 0,
        isLoading: apiResult.isLoading,
        isError: !!apiResult.error,
        mutate: apiResult.mutate,
      }
    }

    // Use mock data
    const mockData = groupId ? getFindingsByGroupId(groupId) : []
    return {
      data: mockData,
      total: mockData.length,
      isLoading: false,
      isError: false,
      mutate: () => {},
    }
  }, [apiResult.data, apiResult.isLoading, apiResult.error, apiResult.mutate, groupId])

  return result
}

// ============================================
// STATS HOOK
// ============================================

interface UseAssetGroupStatsReturn {
  data: ReturnType<typeof getMockStats> & {
    /** Set when the finding counts lag: they miss changes after this time. */
    findingsAsOf?: string
  }
  isLoading: boolean
  isError: boolean
  mutate: () => void
}

export function useAssetGroupStats(): UseAssetGroupStatsReturn {
  const apiResult = useAssetGroupStatsApi()

  const result = useMemo(() => {
    if (USE_REAL_API) {
      // Transform API stats to match mock data format
      const apiStats = apiResult.data
      return {
        // The stats response declares every field optional, and the view model
        // requires them; fall back to the zeroed mock shape per field rather
        // than pretending the server always sends a complete object.
        data: apiStats
          ? {
              ...getMockStats(),
              total: apiStats.total ?? 0,
              byEnvironment: (apiStats.by_environment ??
                getMockStats().byEnvironment) as UseAssetGroupStatsReturn['data']['byEnvironment'],
              byCriticality: (apiStats.by_criticality ??
                getMockStats().byCriticality) as UseAssetGroupStatsReturn['data']['byCriticality'],
              totalAssets: apiStats.total_assets ?? 0,
              totalFindings: apiStats.total_findings ?? 0,
              averageRiskScore: apiStats.average_risk_score ?? 0,
              findingsAsOf: apiStats.findings_as_of,
            }
          : getMockStats(),
        isLoading: apiResult.isLoading,
        isError: !!apiResult.error,
        mutate: apiResult.mutate,
      }
    }

    // Use mock data
    return {
      data: getMockStats(),
      isLoading: false,
      isError: false,
      mutate: () => {},
    }
  }, [apiResult.data, apiResult.isLoading, apiResult.error, apiResult.mutate])

  return result
}

// ============================================
// MUTATION HOOKS
// ============================================

interface MutationResult<T = void> {
  trigger: (arg?: T) => Promise<void>
  isMutating: boolean
}

/**
 * Hook for creating an asset group
 */
export function useCreateAssetGroup(): MutationResult<CreateAssetGroupInput> {
  const apiMutation = useCreateAssetGroupApi()
  const { t } = useTranslation()

  const trigger = async (input?: CreateAssetGroupInput) => {
    if (!input) return

    if (USE_REAL_API) {
      try {
        const apiInput = transformCreateAssetGroupInput(input)
        const created = await apiMutation.trigger(apiInput)
        await invalidateAssetGroupsCache()
        toast.success(t('assetGroups.toast.created', 'Asset group created'), {
          description: input.name,
        })
        // A pasted list is matched once the group exists.
        if (input.paste && created?.id) {
          try {
            const res = await pasteIntoGroup(created.id, {
              text: input.paste.text,
              createMissing: input.paste.createMissing,
            })
            await invalidateAssetGroupsCache()
            toast.success(
              t(
                'assetGroups.members.paste.createdResult',
                '{added} added from the list, {missing} not found, {rejected} rejected',
                { added: res.added, missing: res.not_found, rejected: res.rejected.length }
              )
            )
          } catch (error) {
            toast.error(
              getErrorMessage(
                error,
                t(
                  'assetGroups.members.paste.createdFailed',
                  'The group was created but the list could not be added'
                )
              )
            )
          }
        }
      } catch (error) {
        toast.error(
          getErrorMessage(
            error,
            t('assetGroups.toast.createFailed', 'Could not create asset group')
          )
        )
        throw error
      }
    } else {
      // Mock: just show toast
      const totalAssets = (input.existingAssetIds?.length || 0) + (input.newAssets?.length || 0)
      toast.success(t('assetGroups.toast.created', 'Asset group created'), {
        description:
          totalAssets > 0
            ? t(
                'assetGroups.toast.createdWithAssets',
                '{name} with {count, plural, one {# asset} other {# assets}}',
                { name: input.name, count: totalAssets }
              )
            : input.name,
      })
    }
  }

  return {
    trigger,
    isMutating: apiMutation.isMutating,
  }
}

/**
 * Hook for updating an asset group
 */
export function useUpdateAssetGroup(groupId: string): MutationResult<UpdateAssetGroupInput> {
  const apiMutation = useUpdateAssetGroupApi(groupId)
  const { t } = useTranslation()

  const trigger = async (input?: UpdateAssetGroupInput) => {
    if (!input) return

    if (USE_REAL_API) {
      try {
        const apiInput = transformUpdateAssetGroupInput(input)
        await apiMutation.trigger(apiInput)
        await invalidateAssetGroupCache(groupId)
        await invalidateAssetGroupsCache()
        toast.success(t('assetGroups.toast.updated', 'Asset group updated'))
      } catch (error) {
        toast.error(
          getErrorMessage(
            error,
            t('assetGroups.toast.updateFailed', 'Could not update asset group')
          )
        )
        throw error
      }
    } else {
      // Mock: just show toast
      toast.success(t('assetGroups.toast.updated', 'Asset group updated'))
    }
  }

  return {
    trigger,
    isMutating: apiMutation.isMutating,
  }
}

/**
 * Hook for deleting an asset group
 */
export function useDeleteAssetGroup(groupId: string): MutationResult {
  const apiMutation = useDeleteAssetGroupApi(groupId)
  const { t } = useTranslation()

  const trigger = async () => {
    if (USE_REAL_API) {
      try {
        await apiMutation.trigger()
        // The group is gone: its own reads are dropped, not asked again
        // (each one answered "not found" in a toast of its own).
        await invalidateAssetGroupsCacheAfterDelete(groupId)
        toast.success(t('assetGroups.toast.deleted', 'Asset group deleted'))
      } catch (error) {
        toast.error(
          getErrorMessage(
            error,
            t('assetGroups.toast.deleteFailed', 'Could not delete asset group')
          )
        )
        throw error
      }
    } else {
      // Mock: just show toast
      toast.success(t('assetGroups.toast.deleted', 'Asset group deleted'))
    }
  }

  return {
    trigger,
    isMutating: apiMutation.isMutating,
  }
}

/**
 * Hook for removing assets from a group
 */
export function useRemoveAssetsFromGroup(groupId: string): MutationResult<string[]> {
  const apiMutation = useRemoveAssetsFromGroupApi(groupId)
  const { t } = useTranslation()

  const trigger = async (assetIds?: string[]) => {
    if (!assetIds || assetIds.length === 0) return

    if (USE_REAL_API) {
      try {
        await apiMutation.trigger({ asset_ids: assetIds })
        // Invalidate both group and groups list cache to refresh counts
        await invalidateAssetGroupCache(groupId)
        await invalidateAssetGroupsCache()
        toast.success(
          t(
            'assetGroups.toast.assetsRemoved',
            '{count, plural, one {Removed # asset from the group} other {Removed # assets from the group}}',
            { count: assetIds.length }
          )
        )
      } catch (error) {
        toast.error(
          getErrorMessage(
            error,
            t('assetGroups.toast.assetsRemoveFailed', 'Could not remove assets')
          )
        )
        throw error
      }
    } else {
      // Mock: just show toast
      toast.success(
        t(
          'assetGroups.toast.assetsRemoved',
          '{count, plural, one {Removed # asset from the group} other {Removed # assets from the group}}',
          { count: assetIds.length }
        )
      )
    }
  }

  return {
    trigger,
    isMutating: apiMutation.isMutating,
  }
}

/**
 * Hook for adding assets to a group
 */
export function useAddAssetsToGroup(groupId: string): MutationResult<string[]> {
  const apiMutation = useAddAssetsToGroupApi(groupId)
  const { t } = useTranslation()

  const trigger = async (assetIds?: string[]) => {
    if (!assetIds || assetIds.length === 0) return

    if (USE_REAL_API) {
      try {
        await apiMutation.trigger({ asset_ids: assetIds })
        // Invalidate cache to refresh counts
        await invalidateAssetGroupCache(groupId)
        await invalidateAssetGroupsCache()
        toast.success(
          t(
            'assetGroups.toast.assetsAdded',
            '{count, plural, one {Added # asset to the group} other {Added # assets to the group}}',
            { count: assetIds.length }
          )
        )
      } catch (error) {
        toast.error(
          getErrorMessage(error, t('assetGroups.toast.assetsAddFailed', 'Could not add assets'))
        )
        throw error
      }
    } else {
      // Mock: just show toast
      toast.success(
        t(
          'assetGroups.toast.assetsAdded',
          '{count, plural, one {Added # asset to the group} other {Added # assets to the group}}',
          { count: assetIds.length }
        )
      )
    }
  }

  return {
    trigger,
    isMutating: apiMutation.isMutating,
  }
}

/**
 * Hook for bulk operations
 */
export function useBulkAssetGroupOperations() {
  const bulkUpdateMutation = useBulkUpdateAssetGroupsApi()
  const bulkDeleteMutation = useBulkDeleteAssetGroupsApi()
  const { t } = useTranslation()

  const bulkUpdate = async (
    groupIds: string[],
    update: { environment?: string; criticality?: string }
  ) => {
    if (USE_REAL_API) {
      try {
        await bulkUpdateMutation.trigger({
          group_ids: groupIds,
          update: {
            environment: update.environment as
              'production' | 'staging' | 'development' | 'testing' | undefined,
            criticality: update.criticality as RatedCriticality | undefined,
          },
        })
        await invalidateAssetGroupsCache()
        toast.success(
          t(
            'assetGroups.toast.groupsUpdated',
            '{count, plural, one {Updated # group} other {Updated # groups}}',
            { count: groupIds.length }
          )
        )
      } catch (error) {
        toast.error(
          getErrorMessage(
            error,
            t('assetGroups.toast.groupsUpdateFailed', 'Could not update groups')
          )
        )
        throw error
      }
    } else {
      // Mock
      toast.success(
        t(
          'assetGroups.toast.groupsUpdated',
          '{count, plural, one {Updated # group} other {Updated # groups}}',
          { count: groupIds.length }
        )
      )
    }
  }

  const bulkDelete = async (groupIds: string[]) => {
    if (USE_REAL_API) {
      try {
        await bulkDeleteMutation.trigger({ group_ids: groupIds })
        await invalidateAssetGroupsCache()
        toast.success(
          t(
            'assetGroups.toast.groupsDeleted',
            '{count, plural, one {Deleted # group} other {Deleted # groups}}',
            { count: groupIds.length }
          )
        )
      } catch (error) {
        toast.error(
          getErrorMessage(
            error,
            t('assetGroups.toast.groupsDeleteFailed', 'Could not delete groups')
          )
        )
        throw error
      }
    } else {
      // Mock
      toast.success(
        t(
          'assetGroups.toast.groupsDeleted',
          '{count, plural, one {Deleted # group} other {Deleted # groups}}',
          { count: groupIds.length }
        )
      )
    }
  }

  return {
    bulkUpdate,
    bulkDelete,
    isMutating: bulkUpdateMutation.isMutating || bulkDeleteMutation.isMutating,
  }
}
