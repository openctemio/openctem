/**
 * Sensor results no job asked for (api RFC-040 §5.3): the tenant's policy and
 * the review of the reports it held back.
 */

'use client'

import useSWR, { type SWRConfiguration } from 'swr'

import { get, post, put } from './client'
import { useTenant } from '@/context/tenant-provider'
import { sensorEndpoints } from './endpoints'

export type ResultPolicyMode = 'warn' | 'quarantine'

/** GET/PUT /sensors/result-policy. */
export interface SensorResultPolicy {
  mode: ResultPolicyMode
  allow_advisory_evidence: boolean
  default_mode: string
  default_trusted_mode: ResultPolicyMode
  updated_at: string | null
  updated_by: string | null
}

export type HeldResultStatus = 'pending' | 'accepted' | 'discarded'

/** One held report (the list carries no payload). */
export interface HeldResult {
  id: string
  sensor_id: string
  sensor_name: string
  sensor_type: string
  protocol: string
  route: string
  report_id: string
  segment?: number
  tool_name: string
  reason: string
  assets_count: number
  findings_count: number
  payload_size: number
  status: HeldResultStatus
  /** Whether what the report contains is stored already. */
  applied: 'no' | 'possibly' | 'yes'
  created_at: string
  reviewed_by?: string
  reviewed_at?: string
  result?: Record<string, unknown>
}

export interface HeldResultPreview {
  assets: { ref: string; type: string; value: string }[]
  findings: { title: string; severity: string; rule_id?: string; asset_ref?: string }[]
  assets_omitted: number
  findings_omitted: number
}

export interface HeldResultDetail extends HeldResult {
  preview?: HeldResultPreview
}

export interface HeldResultList {
  data: HeldResult[]
  total: number
  page: number
  per_page: number
  total_pages: number
}

export interface AcceptHeldResultResponse {
  assets_created: number
  assets_updated: number
  findings_created: number
  findings_updated: number
  findings_auto_reopened: number
  errors?: string[]
}

const noFocus = { revalidateOnFocus: false }

export function useSensorResultPolicy(enabled = true, config?: SWRConfiguration) {
  const { currentTenant } = useTenant()
  const key = currentTenant && enabled ? sensorEndpoints.resultPolicy() : null
  return useSWR<SensorResultPolicy>(key, (url: string) => get<SensorResultPolicy>(url), {
    ...noFocus,
    ...config,
  })
}

export function updateSensorResultPolicy(body: {
  mode: ResultPolicyMode
  allow_advisory_evidence: boolean
}): Promise<SensorResultPolicy> {
  return put<SensorResultPolicy>(sensorEndpoints.resultPolicy(), body)
}

export function useHeldResults(
  filters: { status?: HeldResultStatus; page?: number; per_page?: number },
  enabled = true
) {
  const { currentTenant } = useTenant()
  const key = currentTenant && enabled ? sensorEndpoints.heldResults(filters) : null
  return useSWR<HeldResultList>(key, (url: string) => get<HeldResultList>(url), noFocus)
}

export function useHeldResult(id: string | null) {
  const { currentTenant } = useTenant()
  const key = currentTenant && id ? sensorEndpoints.heldResult(id) : null
  return useSWR<HeldResultDetail>(key, (url: string) => get<HeldResultDetail>(url), noFocus)
}

export function acceptHeldResult(id: string): Promise<AcceptHeldResultResponse> {
  return post<AcceptHeldResultResponse>(sensorEndpoints.acceptHeldResult(id))
}

export function discardHeldResult(id: string): Promise<void> {
  return post<void>(sensorEndpoints.discardHeldResult(id))
}
