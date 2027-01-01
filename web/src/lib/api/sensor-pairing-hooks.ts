/**
 * Interactive sensor pairing, user plane (api docs/rfcs/RFC-052 §4.1, §4.5).
 *
 * A sensor creates its own key and asks to pair; it prints one code and the
 * link to approve it on (/activate?code=...). An administrator opens the link,
 * or the Add sensor dialog finds the sensor by itself (its command carries the
 * code), picks the fingerprint the host shows out of three and approves with
 * step-up re-authentication. No secret passes through the browser: the code
 * and fingerprint are public values.
 *
 * Every route is tenant-scoped by the session. Unknown, expired, used and
 * other-organization codes all answer one 404.
 */

'use client'

import useSWR, { type SWRConfiguration } from 'swr'

import { useTenant } from '@/context/tenant-provider'
import type { components } from '@/lib/api/generated/api.types'

import { get, post, put } from './client'
import type { SensorPosition } from './sensor-types'

type Schemas = components['schemas']

/** A pairing request as the API shows it to this organization. */
export type SensorPairingView =
  Schemas['github_com_openctemio_openctem_api_internal_app_sensorpairing.View']
export type SensorPairingHostFacts =
  Schemas['github_com_openctemio_openctem_api_pkg_domain_sensor.PairingHostFacts']

/** What the approver must present: TOTP, the password, or a recent sign-in. */
export type StepUpMethod = 'totp' | 'password' | 'fresh_sign_in'

export interface StepUpProof {
  totp?: string
  password?: string
}

export interface ApprovePairingRequest {
  /** The code the approver entered (forward mode); not needed for an expectation. */
  code?: string
  /**
   * The fingerprint the approver picked from view.fingerprint_choices: the
   * one the host shows. Any other closes the request (409 FINGERPRINT_MISMATCH).
   */
  fingerprint: string
  /**
   * The organization the review showed (view.organization_id). The API
   * refuses the approval when the session is now in another organization.
   */
  organization_id: string
  step_up: StepUpProof
  name: string
  type: string
  zone_ids: string[]
  grant_profile: string
  /**
   * The sensor this request re-pairs (view.repair_sensor_id); empty for a
   * request that adds a sensor. The API refuses a mismatch with 409
   * REPAIR_NOT_ACKNOWLEDGED. A re-pair keeps the sensor's name, zones and
   * grant, so name, type, zone_ids and grant_profile are ignored.
   */
  repair_sensor_id?: string
  /**
   * Make the new sensor Trusted for active scanning at once. Only when
   * view.trust_eligible, for a profile without credentials or push ingest,
   * with sensors:grant:widen; the API refuses anything else.
   */
  trusted?: boolean
  /**
   * Private networks the sensor scans: it joins the zone with exactly these
   * ranges, or a new one, in the approval (sensors:zones:write).
   */
  ranges?: string[]
  /** Where the new sensor stands; not sent for a re-pair, which keeps its own. */
  position?: SensorPosition
}

/** Why an administrator re-pairs a sensor (required with repair_sensor_id). */
export type RepairReason = 'lost_identity' | 'host_moved' | 'key_compromised' | 'install_method'

export const REPAIR_REASONS: RepairReason[] = [
  'lost_identity',
  'host_moved',
  'key_compromised',
  'install_method',
]

export interface CreateExpectationRequest {
  name?: string
  zone_ids?: string[]
  grant_profile?: string
  repair_sensor_id?: string
  repair_reason?: RepairReason
}

/** One signing key of a key-bound sensor (GET /sensors/{id}/keys). */
export interface SensorSigningKey {
  id: string
  fingerprint: string
  status: 'pending' | 'active' | 'revoked'
  created_at: string
  revoked_reason?: string
}

/**
 * Revokes every active signing key of a sensor ("Revoke the current key
 * now" in the re-pair dialog): the sensor stops at its next request and its
 * leased commands are taken back. Returns how many keys were revoked.
 */
export async function revokeActiveSensorKeys(sensorId: string): Promise<number> {
  const base = `/api/v1/sensors/${encodeURIComponent(sensorId)}/keys`
  const keys = await get<SensorSigningKey[]>(base)
  const active = keys.filter((k) => k.status === 'active')
  for (const k of active) {
    await post<void>(`${base}/${encodeURIComponent(k.id)}/revoke`, {})
  }
  return active.length
}

export interface SensorIdentityPolicy {
  /** True: new sensors may still get a bearer key. False: pairing only. */
  bearer_keys_allowed: boolean
  /**
   * True: a bearer-key sensor may not bind its own signing key; an
   * administrator re-pairs it. False (default): self-binding, audited.
   */
  key_bind_requires_approval?: boolean
  /**
   * False: Add sensor shows every install step instead of the one line that
   * pipes a script to a shell. Absent on an older API (offered).
   */
  short_install_allowed?: boolean
}

export const SENSOR_PAIRINGS_PATH = '/api/v1/sensor-pairings'
export const SENSOR_IDENTITY_POLICY_PATH = '/api/v1/sensors/identity-policy'

export function lookupPairing(code: string): Promise<SensorPairingView> {
  return post<SensorPairingView>(`${SENSOR_PAIRINGS_PATH}/lookup`, { code })
}

export function createPairingExpectation(
  body: CreateExpectationRequest
): Promise<SensorPairingView> {
  return post<SensorPairingView>(`${SENSOR_PAIRINGS_PATH}/expectations`, body)
}

export function approvePairing(
  id: string,
  body: ApprovePairingRequest
): Promise<SensorPairingView> {
  return post<SensorPairingView>(`${SENSOR_PAIRINGS_PATH}/${encodeURIComponent(id)}/approve`, body)
}

/**
 * Rejects a request. A request no organization claimed yet (the sensor showed
 * the code) is rejected only with its code; an expectation needs none.
 */
export function rejectPairing(id: string, code?: string): Promise<void> {
  return post<void>(
    `${SENSOR_PAIRINGS_PATH}/${encodeURIComponent(id)}/reject`,
    code ? { code } : {}
  )
}

/** Poll interval of an expectation while the dialog waits for the sensor. */
export const EXPECTATION_POLL_MS = 3000

/** Statuses after which a pairing request no longer changes on its own. */
export function pairingSettled(status?: string): boolean {
  return (
    status === 'approved' || status === 'completed' || status === 'denied' || status === 'expired'
  )
}

/**
 * The next poll of an expectation: none once the SAS is known or the request
 * settled, EXPECTATION_POLL_MS before that.
 *
 * Module scope on purpose. SWR restarts its polling timer whenever the
 * `refreshInterval` it is given changes identity, so an inline arrow
 * re-created on every render resets the timer each render: a page that
 * re-renders faster than the interval (a 1 s countdown) never polls at all.
 */
export function expectationRefreshInterval(latest?: SensorPairingView): number {
  return latest && (latest.sas || pairingSettled(latest.status)) ? 0 : EXPECTATION_POLL_MS
}

/**
 * An expectation of this organization, polled until the sensor connected and
 * revealed its nonce (the SAS is then known) or the request settled.
 *
 * A failed poll is not retried on its own (SWR then stops polling until the
 * error clears): the caller shows `error` and offers `mutate` as "Check now".
 */
export function usePairingExpectation(id: string | null, config?: SWRConfiguration) {
  const { currentTenant } = useTenant()
  return useSWR<SensorPairingView>(
    currentTenant && id ? `${SENSOR_PAIRINGS_PATH}/expectations/${encodeURIComponent(id)}` : null,
    (url: string) => get<SensorPairingView>(url),
    {
      revalidateOnFocus: false,
      shouldRetryOnError: false,
      refreshInterval: expectationRefreshInterval,
      ...config,
    }
  )
}

export function useSensorIdentityPolicy(enabled = true) {
  const { currentTenant } = useTenant()
  return useSWR<SensorIdentityPolicy>(
    currentTenant && enabled ? SENSOR_IDENTITY_POLICY_PATH : null,
    (url: string) => get<SensorIdentityPolicy>(url),
    { revalidateOnFocus: false, shouldRetryOnError: false }
  )
}

export function setSensorIdentityPolicy(
  policy: Partial<SensorIdentityPolicy>
): Promise<SensorIdentityPolicy> {
  return put<SensorIdentityPolicy>(SENSOR_IDENTITY_POLICY_PATH, policy)
}

export const SENSOR_INSTALL_TEMPLATES_PATH = '/api/v1/sensors/install-templates'

/** What a new sensor will scan (the Add sensor dialog's first question). */
export type InstallPurpose = 'internet' | 'internal' | 'both'

/**
 * The answer that shapes the install command. internal and both add
 * SENSOR_ALLOW_PRIVATE_TARGETS=1 (the host owner's consent, visible in the
 * command); allowed_ranges (internal only) also pins the host to those
 * private networks.
 */
export interface InstallIntent {
  purpose: InstallPurpose
  allowed_ranges?: string[]
}

/**
 * Install commands for a sensor that pairs. Without a code they are a read
 * (GET /sensors/install-templates), so a page can load them; with a code the
 * console created they come from POST, so the code goes in the body, never
 * the URL, and only after the user asked for a code. No key in them; with a
 * code they pass it as SENSOR_PAIRING_CODE. Same answer shape as a sensor's
 * own config templates (docker, compose, kubernetes, cli, policy). An
 * intent other than internet adds the private-target switch.
 */
export function useSensorInstallTemplates<T>(
  pairingCode: string | null,
  enabled = true,
  intent?: InstallIntent
) {
  const { currentTenant } = useTenant()
  const purpose = intent && intent.purpose !== 'internet' ? intent.purpose : ''
  const ranges = purpose === 'internal' ? (intent?.allowed_ranges ?? []).join(',') : ''
  return useSWR<T>(
    currentTenant && enabled
      ? [SENSOR_INSTALL_TEMPLATES_PATH, pairingCode ?? '', purpose, ranges]
      : null,
    ([url, code, p, r]: [string, string, string, string]) => {
      if (!code) return get<T>(p ? `${url}?purpose=${encodeURIComponent(p)}` : url)
      const body: Record<string, unknown> = { pairing_code: code }
      if (p) body.purpose = p
      if (r) body.allowed_ranges = r.split(',')
      return post<T>(url, body)
    },
    { revalidateOnFocus: false, shouldRetryOnError: false }
  )
}
