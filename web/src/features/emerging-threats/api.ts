'use client'

import { useCallback } from 'react'
import useSWR, { useSWRConfig, type SWRConfiguration } from 'swr'
import { get, post, put } from '@/lib/api/client'
import { usePermissions, Permission } from '@/lib/permissions'
import type {
  EmergingThreatDetail,
  EmergingThreatsPage,
  EmergingThreatsSettings,
  ListFilters,
  NotAffectedReason,
  ResponsePlan,
  ResponseResult,
  TargetState,
} from './types'

export const EMERGING_THREATS_ENDPOINT = '/api/v1/emerging-threats'
export const EMERGING_SETTINGS_ENDPOINT = '/api/v1/organization/settings/emerging-threats'

export const DEFAULT_PER_PAGE = 25

const quietConfig: SWRConfiguration = {
  revalidateOnFocus: false,
  shouldRetryOnError: (error) => !(error?.statusCode >= 400 && error?.statusCode < 500),
  errorRetryCount: 2,
}

/** The list request for a set of filters; the default tab is "affected". */
export function listUrl(f: ListFilters): string {
  const p = new URLSearchParams()
  p.set('view', f.view ?? 'affected')
  if (f.level) p.set('level', f.level)
  if (f.state) p.set('state', f.state)
  if (f.internetOnly) p.set('exposure', 'internet')
  if (f.kevOnly) p.set('kev', 'true')
  if (f.search?.trim()) p.set('search', f.search.trim())
  p.set('page', String(f.page ?? 1))
  p.set('per_page', String(f.perPage ?? DEFAULT_PER_PAGE))
  return `${EMERGING_THREATS_ENDPOINT}?${p.toString()}`
}

export function detailUrl(id: string): string {
  return `${EMERGING_THREATS_ENDPOINT}/${encodeURIComponent(id)}`
}

/** The alert list; `enabled` false sends no request (the URL is not settled yet). */
export function useEmergingThreats(
  filters: ListFilters,
  config?: SWRConfiguration,
  enabled = true
) {
  return useSWR<EmergingThreatsPage>(enabled ? listUrl(filters) : null, (url: string) => get(url), {
    ...quietConfig,
    keepPreviousData: true,
    ...config,
  })
}

export function useEmergingThreat(id: string | undefined, config?: SWRConfiguration) {
  return useSWR<EmergingThreatDetail>(id ? detailUrl(id) : null, (url: string) => get(url), {
    ...quietConfig,
    ...config,
  })
}

/** Re-reads every cached emerging-threat list and record. */
export function useRevalidateEmergingThreats() {
  const { mutate } = useSWRConfig()
  return useCallback(
    () => mutate((key) => typeof key === 'string' && key.startsWith(EMERGING_THREATS_ENDPOINT)),
    [mutate]
  )
}

/** Moves an alert to a state; the API answers the updated alert. */
export function setAlertState(
  id: string,
  state: TargetState,
  extra?: { reason: NotAffectedReason; note?: string }
): Promise<EmergingThreatDetail> {
  const body: Record<string, string> = { state }
  if (extra) {
    body.reason = extra.reason
    if (extra.note?.trim()) body.note = extra.note.trim()
  }
  return post<EmergingThreatDetail>(`${detailUrl(id)}/state`, body)
}

export function responseUrl(id: string): string {
  return `${detailUrl(id)}/response`
}

/** The plan of "Start response", read while the dialog is open. */
export function useResponsePlan(id: string, open: boolean) {
  return useSWR<ResponsePlan>(open ? responseUrl(id) : null, (url: string) => get(url), {
    ...quietConfig,
    revalidateIfStale: true,
  })
}

/**
 * Starts the response: a campaign with one task per owner, or one task.
 * A second start answers the existing response (already_existed).
 */
export function startResponse(id: string, dueDate: string): Promise<ResponseResult> {
  return post<ResponseResult>(responseUrl(id), dueDate ? { due_date: dueDate } : {})
}

/** The organization's emerging-threat policy (owners and admins). */
export function useEmergingThreatsSettings(config?: SWRConfiguration) {
  const { can } = usePermissions()
  const key = can(Permission.TeamUpdate) ? EMERGING_SETTINGS_ENDPOINT : null
  return useSWR<EmergingThreatsSettings>(key, (url: string) => get(url), {
    ...quietConfig,
    ...config,
  })
}

export function updateEmergingThreatsSettings(
  payload: EmergingThreatsSettings
): Promise<EmergingThreatsSettings> {
  return put<EmergingThreatsSettings>(EMERGING_SETTINGS_ENDPOINT, payload)
}
