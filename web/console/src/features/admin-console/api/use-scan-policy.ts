'use client'

import useSWR from 'swr'
import { adminFetch, adminFetcher } from '@console/lib/admin-api/client'

/**
 * The platform policy for scan approval (RFC-073 §5): let the organization
 * choose, or set the least mode, on or strict.
 */
export type ScanApprovalPolicy = 'tenant_controlled' | 'on' | 'strict'

/** An organization's scan approval in force. */
export type ScanApprovalMode = 'off' | 'on' | 'strict'

export interface ScanPolicyDefault {
  policy: ScanApprovalPolicy
  version: number
}

export interface ScanPolicyOrganization {
  /** The organization's own policy; null follows the platform default. */
  override: ScanApprovalPolicy | null
  policy: ScanApprovalPolicy
  source: 'platform_default' | 'organization_override'
  platform_default: ScanApprovalPolicy
  /** The organization's scan approval in force (its owner's choice under the policy). */
  effective_mode: ScanApprovalMode
  /** The owner's choice waits until then (the platform used to keep approval off). */
  choice_applies_at?: string
}

const DEFAULT_KEY = '/settings/scan-approval-policy'
const orgKey = (tenantId: string) => `/tenants/${encodeURIComponent(tenantId)}/scan-approval-policy`

/** The platform default (any administrator reads it). */
export function useScanPolicyDefault() {
  return useSWR<ScanPolicyDefault>(DEFAULT_KEY, adminFetcher)
}

/** One organization's policy (any administrator reads it). */
export function useScanPolicyOrganization(tenantId: string | undefined) {
  return useSWR<ScanPolicyOrganization>(tenantId ? orgKey(tenantId) : null, adminFetcher)
}

/** Super admin, a fresh authenticator code and a reason. */
export function saveScanPolicyDefault(input: {
  policy: ScanApprovalPolicy
  version: number
  reason: string
  totp_code: string
}) {
  return adminFetch<ScanPolicyDefault>(DEFAULT_KEY, { method: 'PUT', body: input })
}

/** Super admin; policy null follows the platform default. */
export function saveScanPolicyOrganization(
  tenantId: string,
  input: { policy: ScanApprovalPolicy | null; reason: string; totp_code: string }
) {
  return adminFetch<ScanPolicyOrganization>(orgKey(tenantId), { method: 'PUT', body: input })
}

/**
 * "Require a verified domain before platform sensors scan a target"
 * (RFC-054 §8.1). Default off; a public multi-tenant cloud turns it on.
 */
export interface PlatformSensorProof {
  required: boolean
  /** The value while nothing is stored (on for a hosted service). */
  default: boolean
  version: number
}

const PROOF_KEY = '/settings/platform-sensor-proof'

/** The setting (any administrator reads it). */
export function usePlatformSensorProof() {
  return useSWR<PlatformSensorProof>(PROOF_KEY, adminFetcher)
}

/** Super admin, a fresh authenticator code and a reason. */
export function savePlatformSensorProof(input: {
  required: boolean
  version: number
  reason: string
  totp_code: string
}) {
  return adminFetch<PlatformSensorProof>(PROOF_KEY, { method: 'PUT', body: input })
}

/**
 * A single-use shared sensor enrollment token (RFC-100 §7). The token is
 * returned once and never shown again.
 */
export interface SharedSensorEnrollmentToken {
  id: string
  token: string
  name: string
  expires_at: string
}

/** Super admin, a fresh authenticator code and a reason. */
export function createSharedSensorEnrollmentToken(input: {
  name: string
  ttl_minutes: number
  reason: string
  totp_code: string
}) {
  return adminFetch<SharedSensorEnrollmentToken>('/shared-sensors/enrollment-tokens', {
    method: 'POST',
    body: input,
  })
}

/**
 * Shared sensors on this instance (RFC-100 §5): the instance switch (off by
 * default) and whether organizations without a decision may use them
 * (null until the administrator chooses; null refuses them; turning the
 * switch on needs the choice in the same change). `ready` is false while shared sensors cannot be used yet; the
 * API refuses to turn the switch on until then.
 */
export interface SharedSensorsSetting {
  enabled: boolean
  new_orgs: boolean | null
  ready: boolean
  version: number
}

const SHARED_KEY = '/settings/shared-sensors'

/** The setting (any administrator reads it). */
export function useSharedSensorsSetting() {
  return useSWR<SharedSensorsSetting>(SHARED_KEY, adminFetcher)
}

/** Super admin, a fresh authenticator code and a reason. */
export function saveSharedSensorsSetting(input: {
  enabled: boolean
  /** Required when enabled is true. */
  new_orgs: boolean | null
  version: number
  reason: string
  totp_code: string
}) {
  return adminFetch<SharedSensorsSetting>(SHARED_KEY, { method: 'PUT', body: input })
}

/**
 * "Shared sensors may scan internal zones" (RFC-100 §6.1). Default off on
 * every deployment; stored but not enforced until instance scan zones land.
 */
export interface SharedSensorInternalZones {
  allowed: boolean
  default: boolean
  /** False while the setting is stored but nothing reads it yet. */
  enforced: boolean
  version: number
}

const INTERNAL_ZONES_KEY = '/settings/shared-sensor-internal-zones'

/** The setting (any administrator reads it). */
export function useSharedSensorInternalZones() {
  return useSWR<SharedSensorInternalZones>(INTERNAL_ZONES_KEY, adminFetcher)
}

/** Super admin, a fresh authenticator code and a reason. */
export function saveSharedSensorInternalZones(input: {
  allowed: boolean
  version: number
  reason: string
  totp_code: string
}) {
  return adminFetch<SharedSensorInternalZones>(INTERNAL_ZONES_KEY, { method: 'PUT', body: input })
}

/**
 * Shared sensor anomaly alert thresholds (RFC-100 §9), per organization per
 * UTC day; 0 turns a signal off.
 */
export interface SharedSensorAnomaly {
  distinct_domains_per_day: number
  failures_per_day: number
  deny_list_hits_per_day: number
  version: number
}

export type SharedSensorAnomalyThresholds = Omit<SharedSensorAnomaly, 'version'>

const ANOMALY_KEY = '/settings/shared-sensor-anomaly'

/** The thresholds (any administrator reads them). */
export function useSharedSensorAnomaly() {
  return useSWR<SharedSensorAnomaly>(ANOMALY_KEY, adminFetcher)
}

/** Super admin, a fresh authenticator code and a reason. */
export function saveSharedSensorAnomaly(
  input: SharedSensorAnomalyThresholds & { version: number; reason: string; totp_code: string }
) {
  return adminFetch<SharedSensorAnomaly>(ANOMALY_KEY, { method: 'PUT', body: input })
}

/**
 * Egress addresses of shared sensors (RFC-100 §9): public IP addresses or
 * CIDR ranges, for every region (`global`) and per region. Organizations
 * that may use shared sensors see them to allowlist the scanners. The API
 * refuses private and other internal ranges.
 */
export interface SharedSensorsEgress {
  global: string[]
  regions: Record<string, string[]>
  version: number
}

const EGRESS_KEY = '/settings/shared-sensors/egress'

/** The list (any administrator reads it). */
export function useSharedSensorsEgress() {
  return useSWR<SharedSensorsEgress>(EGRESS_KEY, adminFetcher)
}

/** Super admin, a fresh authenticator code and a reason; replaces the list. */
export function saveSharedSensorsEgress(input: {
  global: string[]
  regions: Record<string, string[]>
  version: number
  reason: string
  totp_code: string
}) {
  return adminFetch<SharedSensorsEgress>(EGRESS_KEY, { method: 'PUT', body: input })
}
