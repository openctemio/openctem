'use client'

/**
 * How long a branch may go unscanned before a finding open on it reads "Not
 * scanned since <date>" on the finding page. Display only: it changes no
 * status. Reading needs settings:read; saving needs settings:write and the
 * owner or administrator role (useCanMutate reads the route gate).
 */

import useSWR from 'swr'
import { get, put } from '@/lib/api/client'
import { usePermissions, Permission } from '@/lib/permissions'

export const BRANCH_STATE_ENDPOINT = '/api/v1/organization/settings/branch-state'

export const MIN_STALE_DAYS = 1
export const MAX_STALE_DAYS = 365

export interface BranchStateSettings {
  stale_after_days: number
}

export function useBranchStateSettings() {
  const { can } = usePermissions()
  return useSWR<BranchStateSettings>(
    can(Permission.SettingsRead) ? BRANCH_STATE_ENDPOINT : null,
    (url: string) => get<BranchStateSettings>(url),
    { revalidateOnFocus: false }
  )
}

export function updateBranchStateSettings(days: number): Promise<BranchStateSettings> {
  return put<BranchStateSettings>(BRANCH_STATE_ENDPOINT, { stale_after_days: days })
}

/** Whole days within the allowed range, as typed (a string from the input). */
export function parseStaleDays(raw: string): number | null {
  if (!/^\d{1,4}$/.test(raw.trim())) return null
  const n = Number(raw)
  return n >= MIN_STALE_DAYS && n <= MAX_STALE_DAYS ? n : null
}
