'use client'

import useSWR from 'swr'
import { adminFetch, adminFetcher } from '@console/lib/admin-api/client'
import type { AITestFindings } from '@/lib/ai-connection'
import type {
  AlertDestination,
  AlertDestinations,
  AlertWebhookSettings,
  CaptchaSettings,
  EmailRelayMode,
  EmailRelaySettings,
  FeedFreshnessLimits,
  LeakedClearFields,
  LeakedClearFieldsResult,
  LeakedSecretStorageSettings,
  OutboundConnectionsInput,
  OutboundConnectionsSettings,
  OutboundTestResult,
  PrivateDestinationsSettings,
  SecondApprovalSettings,
  DestinationTestResult,
  MFAFloor,
  MFAFloorSettings,
  PlatformAISettings,
  RegionSettings,
  ScanIdentificationSettings,
  SocialCheckResult,
  SocialLoginSettings,
  StorageQuotaSettings,
  TenableConnectorSetting,
  FeedProbeResult,
  VulnFeedSourcesSettings,
} from '../types'

/*
 * The settings that moved from server environment variables into the
 * console (RFC-079). Any administrator reads them; secrets never come back.
 * Changes need a super admin and the console step-up (adminFetch asks for
 * it); the guarded ones also need a reason.
 */

const CAPTCHA = '/settings/captcha'
const REGION = '/settings/region'
const QUOTA = '/settings/storage-quota'
const ALERTS = '/settings/alerts'
const ALERT_DESTINATIONS = '/alert-destinations'
const AI = '/settings/ai'
const SOCIAL = '/settings/social-login-providers'
const MFA_FLOOR = '/settings/auth-mfa'
const EMAIL_RELAY = '/settings/email-relay'
const LEAKED_SECRETS = '/settings/leaked-secret-storage'
const SECOND_APPROVAL = '/settings/second-approval'
const PRIVATE_DESTINATIONS = '/settings/private-destinations'
const OUTBOUND = '/settings/outbound-connections'
const SCAN_IDENT = '/settings/scan-identification'
const VULNFEED_SOURCES = '/settings/vulnfeed-sources'
const FEED_FRESHNESS = '/settings/feed-freshness'
const TENABLE_CONNECTOR = '/settings/tenable-connector'

export const useCaptchaSettings = () => useSWR<CaptchaSettings>(CAPTCHA, adminFetcher)
export const useRegionSettings = () => useSWR<RegionSettings>(REGION, adminFetcher)
export const useStorageQuota = () => useSWR<StorageQuotaSettings>(QUOTA, adminFetcher)
export const useAlertWebhook = () => useSWR<AlertWebhookSettings>(ALERTS, adminFetcher)
/** Shared by the Alerts page, its notice, the header mark and Overview. */
export const useAlertDestinations = () =>
  useSWR<AlertDestinations>(ALERT_DESTINATIONS, adminFetcher, { shouldRetryOnError: false })
export const useSocialLoginSettings = () => useSWR<SocialLoginSettings>(SOCIAL, adminFetcher)
export const usePlatformAI = () => useSWR<PlatformAISettings>(AI, adminFetcher)
export const useMFAFloor = () => useSWR<MFAFloorSettings>(MFA_FLOOR, adminFetcher)
export const useEmailRelay = () => useSWR<EmailRelaySettings>(EMAIL_RELAY, adminFetcher)
export const useLeakedSecretStorage = () =>
  useSWR<LeakedSecretStorageSettings>(LEAKED_SECRETS, adminFetcher)
export const useLeakedClearFields = () =>
  useSWR<LeakedClearFields>(`${LEAKED_SECRETS}/clear-fields`, adminFetcher)
/** Any administrator may read it; pass false to skip the request. */
export const useSecondApproval = (enabled = true) =>
  useSWR<SecondApprovalSettings>(enabled ? SECOND_APPROVAL : null, adminFetcher)
export const usePrivateDestinations = () =>
  useSWR<PrivateDestinationsSettings>(PRIVATE_DESTINATIONS, adminFetcher)

export const useTenableConnector = () =>
  useSWR<TenableConnectorSetting>(TENABLE_CONNECTOR, adminFetcher)

export const useOutboundConnections = () =>
  useSWR<OutboundConnectionsSettings>(OUTBOUND, adminFetcher)
export const useScanIdentification = () =>
  useSWR<ScanIdentificationSettings>(SCAN_IDENT, adminFetcher)
export const useFeedFreshnessLimits = () =>
  useSWR<FeedFreshnessLimits>(FEED_FRESHNESS, adminFetcher)
export const useVulnFeedSources = () =>
  useSWR<VulnFeedSourcesSettings>(VULNFEED_SOURCES, adminFetcher)

/** Step-up and a reason; every administrator is notified. */
export function saveScanIdentification(input: {
  user_agent: string
  user_agents: string[]
  user_agent_enforced: boolean
  headers: { name: string; value: string; enforced: boolean }[]
  query: { name: string; value: string } | null
  query_enforced: boolean
  identification_required: boolean
  reason: string
  version: number
}) {
  return adminFetch<ScanIdentificationSettings>(SCAN_IDENT, { method: 'PUT', body: input })
}

/** Super admin, fresh step-up and a reason; raising the floor starts a new grace period. */
export function saveMFAFloor(input: {
  floor: MFAFloor
  grace_days_existing: number
  grace_days_new: number
  reason: string
  version: number
}) {
  return adminFetch<MFAFloorSettings>(MFA_FLOOR, { method: 'PUT', body: input })
}

/** Super admin, fresh step-up and a reason. */
/** Fresh step-up and a reason; every administrator is notified. */
export function saveLeakedSecretStorage(input: {
  store_by_default: boolean
  reason: string
  version: number
}) {
  return adminFetch<LeakedSecretStorageSettings>(LEAKED_SECRETS, { method: 'PUT', body: input })
}

/** Super admin, fresh step-up, a confirmed backup and a reason. Safe to repeat. */
export function encryptLeakedClearFields(input: { backup_made: boolean; reason: string }) {
  return adminFetch<LeakedClearFieldsResult>(`${LEAKED_SECRETS}/encrypt`, {
    method: 'POST',
    body: input,
  })
}

/**
 * Platform owner, fresh step-up and a reason; every administrator is notified.
 * Turning it off needs another platform owner's approval (the console asks).
 */
export function saveSecondApproval(input: { enabled: boolean; reason: string; version: number }) {
  return adminFetch<SecondApprovalSettings>(SECOND_APPROVAL, { method: 'PUT', body: input })
}

/** Platform owner, fresh step-up and a reason; every administrator is notified. */
export function savePrivateDestinations(input: {
  ranges: { cidr: string; note?: string }[]
  reason: string
  version: number
}) {
  return adminFetch<PrivateDestinationsSettings>(PRIVATE_DESTINATIONS, {
    method: 'PUT',
    body: input,
  })
}

/** Resolves a host and reports the guard's decision per address; never connects. */
export function testPrivateDestination(host: string) {
  return adminFetch<DestinationTestResult>(`${PRIVATE_DESTINATIONS}/test`, {
    method: 'POST',
    body: { host },
  })
}

/** Platform owner, fresh step-up and a reason; every administrator is notified. */
export function saveOutboundConnections(
  input: OutboundConnectionsInput & { reason: string; version: number }
) {
  return adminFetch<OutboundConnectionsSettings>(OUTBOUND, { method: 'PUT', body: input })
}

/** One request through a type's route, under the saved settings or a draft. */
export function testOutboundConnection(input: {
  class: string
  url?: string
  draft?: OutboundConnectionsInput
}) {
  return adminFetch<OutboundTestResult>(`${OUTBOUND}/test`, { method: 'POST', body: input })
}

/** Platform owner, fresh step-up and a reason; every administrator is notified. */
export function saveVulnFeedSources(input: {
  base_url: string
  mirrors: string[]
  reason: string
  version: number
}) {
  return adminFetch<VulnFeedSourcesSettings>(VULNFEED_SOURCES, { method: 'PUT', body: input })
}

/** Fetches and verifies the newest signed pointer at each address; imports nothing. */
export function testVulnFeedSources(input: { base_url?: string; mirrors?: string[] }) {
  return adminFetch<{ results: FeedProbeResult[] }>(`${VULNFEED_SOURCES}/test`, {
    method: 'POST',
    body: input,
  })
}

export function saveEmailRelay(input: { mode: EmailRelayMode; reason: string; version: number }) {
  return adminFetch<EmailRelaySettings>(EMAIL_RELAY, { method: 'PUT', body: input })
}

/** Omit `secret` to keep the stored one; "" removes it. */
export function saveCaptcha(input: {
  site_key: string
  secret?: string
  reason: string
  version: number
  /** Save a new secret although the CAPTCHA service could not be asked about it. */
  save_unchecked?: true
}) {
  return adminFetch<CaptchaSettings>(CAPTCHA, { method: 'PUT', body: input })
}

/** Asks Turnstile whether it accepts a secret (the one in force when empty). */
export function verifyCaptchaSecret(secret?: string) {
  return adminFetch<{ result: 'valid' | 'invalid' | 'unreachable' }>(`${CAPTCHA}/verify`, {
    method: 'POST',
    body: secret ? { secret } : {},
  })
}

/** Sets the region once, before the first organization exists. */
export function setRegion(input: { region: string; reason: string }) {
  return adminFetch<RegionSettings>(REGION, { method: 'PUT', body: input })
}

/** Super admin, fresh step-up and a reason; critical audit, every administrator is told. */
export function saveFeedFreshnessLimits(input: {
  bundle_hours: number
  version: number
  reason: string
}) {
  return adminFetch<FeedFreshnessLimits>(FEED_FRESHNESS, { method: 'PUT', body: input })
}

export function saveStorageQuota(input: { default_mb: number; version: number }) {
  return adminFetch<StorageQuotaSettings>(QUOTA, { method: 'PUT', body: input })
}

/** Omit `url` or `secret` to keep the stored value; "" removes it. */
export function saveAlertWebhook(input: {
  enabled: boolean
  url?: string
  secret?: string
  reason: string
  version: number
}) {
  return adminFetch<AlertWebhookSettings>(ALERTS, { method: 'PUT', body: input })
}

/** Sends a test message; a test that was refused is the returned `last_test`. */
export function testAlertDestination(id: AlertDestination['id']) {
  return adminFetch<AlertDestination>(`${ALERT_DESTINATIONS}/${id}/test`, { method: 'POST' })
}

/** Answers "Did you see the test message?" for the test sent at `testedAt`. */
export function answerAlertDestination(
  id: AlertDestination['id'],
  seen: boolean,
  testedAt: string
) {
  return adminFetch<AlertDestination>(`${ALERT_DESTINATIONS}/${id}/seen`, {
    method: 'POST',
    body: { seen, tested_at: testedAt },
  })
}

/** Omit `api_key` to keep the stored key; "" removes it. */
export interface PlatformAIConnection {
  provider: string
  model: string
  base_url: string
  allow_private: boolean
  allowed_models: string[]
  max_parallel: number
  sign_in: string
  /** Replaces every extra header; {} removes them, left out they stay. */
  headers?: Record<string, string>
  calls_per_minute: number
  tenant_calls_per_minute: number
  answer_seconds: number
  ca_pem: string
  api_key?: string
}

export function savePlatformAI(
  input: PlatformAIConnection & { enabled: boolean; reason: string; version: number }
) {
  return adminFetch<PlatformAISettings>(AI, { method: 'PUT', body: input })
}

/** Super admin, fresh step-up and a reason: organizations may then choose to send it real data. */
export function markPlatformAIInternal(input: {
  run_by: string
  passes_nothing_on: boolean
  reason: string
  version: number
}) {
  return adminFetch<PlatformAISettings>(`${AI}/internal`, { method: 'PUT', body: input })
}

/** Ends the mark and every organization's choice. */
export function unmarkPlatformAIInternal(input: { reason: string; version: number }) {
  return adminFetch<PlatformAISettings>(`${AI}/internal`, { method: 'DELETE', body: input })
}

export function saveOrgAIPolicy(input: {
  allow_org_provider: boolean
  reason: string
  version: number
}) {
  return adminFetch<{ allow_org_provider: boolean; version: number }>(`${AI}/org-policy`, {
    method: 'PUT',
    body: input,
  })
}

/**
 * Tests the values of the page; nothing is saved. `models_only` reads the names
 * of the models and asks no model a question.
 */
export function testPlatformAI(input: PlatformAIConnection & { models_only?: boolean }) {
  return adminFetch<AITestFindings & { choose_model?: boolean }>(`${AI}/test`, {
    method: 'POST',
    body: input,
  })
}

/** Omit `secret` to keep the stored one; "" removes it. Empty `scopes` use the defaults. */
export function saveSocialProvider(
  provider: string,
  input: {
    enabled: boolean
    client_id: string
    secret?: string
    scopes: string[]
    reason: string
    version: number
  }
) {
  return adminFetch<SocialLoginSettings>(`${SOCIAL}/${provider}`, { method: 'PUT', body: input })
}

/** Asks the provider whether it accepts a client (the one in force when empty). */
export function testSocialProvider(
  provider: string,
  input: { client_id?: string; secret?: string }
) {
  return adminFetch<{ result: SocialCheckResult }>(`${SOCIAL}/${provider}/test`, {
    method: 'POST',
    body: input,
  })
}

/** Platform owner and a fresh step-up; audited and every administrator notified. */
export function saveTenableConnector(input: { organization_id: string | null; version: number }) {
  return adminFetch<TenableConnectorSetting>(TENABLE_CONNECTOR, { method: 'PUT', body: input })
}
