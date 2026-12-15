'use client'

/**
 * What a team grants on pentest campaigns: GET /api/v1/pentest/groups/{id}/campaign-roles.
 * Counts per role, no campaign names. The add-member dialog shows it before
 * the person is added, because a team that is a tester group on a campaign
 * makes every new member a tester there.
 */

import useSWR from 'swr'
import { fetcher } from '@/lib/api/client'

export interface GroupCampaignRole {
  role: string
  campaigns: number
}

export function groupCampaignRolesKey(groupId: string): string {
  return `/api/v1/pentest/groups/${encodeURIComponent(groupId)}/campaign-roles`
}

/**
 * Nothing is fetched while `enabled` is false. A server without the pentest
 * module answers 404: that is "no campaign access", not an error to show.
 */
export function useGroupCampaignRoles(groupId: string | null | undefined, enabled: boolean) {
  const { data, error, isLoading } = useSWR<GroupCampaignRole[]>(
    groupId && enabled ? groupCampaignRolesKey(groupId) : null,
    fetcher,
    { revalidateOnFocus: false, shouldRetryOnError: false }
  )
  return {
    campaignRoles: Array.isArray(data) ? data : [],
    isLoading,
    error,
  }
}
