'use client'

import useSWR from 'swr'
import { get, post } from '@/lib/api/client'
import { usePermissions, Permission } from '@/lib/permissions'

/** A network service found on (or added to) an asset. */
export interface AssetService {
  id: string
  name?: string
  protocol: string
  port: number
  service_type: string
  product?: string
  version?: string
  exposure: string
  is_public: boolean
  tls_enabled: boolean
  finding_count: number
}

export interface NewAssetService {
  name?: string
  protocol: 'tcp' | 'udp'
  port: number
  service_type: string
  product?: string
  version?: string
  exposure?: 'public' | 'restricted' | 'private'
  is_public?: boolean
}

export function assetServicesUrl(assetId: string): string {
  return `/api/v1/assets/${assetId}/services`
}

/** GET /api/v1/assets/{id}/services (assets:read; the API applies the data scope). */
export function useAssetServices(assetId: string | null) {
  const { can } = usePermissions()
  const key = assetId && can(Permission.AssetsRead) ? assetServicesUrl(assetId) : null
  return useSWR<{ data: AssetService[]; total: number }>(key, get, { revalidateOnFocus: false })
}

/** POST /api/v1/assets/{id}/services (assets:write). */
export function addAssetService(assetId: string, body: NewAssetService): Promise<AssetService> {
  return post<AssetService>(assetServicesUrl(assetId), body)
}
