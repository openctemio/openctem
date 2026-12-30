'use client'

import useSWR from 'swr'
import { get, post } from '@/lib/api/client'
import { useTenant } from '@/context/tenant-provider'
import type {
  OrganizationSSO,
  OrganizationSSODisconnected,
  OrganizationSSOProof,
  OrganizationSSORemoval,
} from '../types'

export const ORGANIZATION_SSO_ENDPOINT = '/api/v1/organization/settings/sso'

const connection = (id: string) =>
  `${ORGANIZATION_SSO_ENDPOINT}/connections/${encodeURIComponent(id)}`

/** The sign-in settings. Owners and administrators only; pass `enabled: false` for others. */
export function useOrganizationSSO({ enabled = true } = {}) {
  const { currentTenant } = useTenant()
  const key = currentTenant && enabled ? [ORGANIZATION_SSO_ENDPOINT, currentTenant.id] : null
  return useSWR<OrganizationSSO>(key, ([url]: [string]) => get<OrganizationSSO>(url))
}

/** What disconnecting would do. Owner only; null asks nothing. */
export function useSSORemoval(connectionId: string | null) {
  const { currentTenant } = useTenant()
  const key =
    currentTenant && connectionId
      ? [`${connection(connectionId)}/removal`, currentTenant.id]
      : null
  return useSWR<OrganizationSSORemoval>(key, ([url]: [string]) => get<OrganizationSSORemoval>(url))
}

export function disconnectSSO(connectionId: string, proof: OrganizationSSOProof) {
  return post<OrganizationSSODisconnected>(`${connection(connectionId)}/disconnect`, proof)
}
