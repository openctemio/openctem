'use client'

import useSWR from 'swr'
import { adminFetch, adminFetcher } from '@console/lib/admin-api/client'

const FEED_RELAY = '/settings/feed-relay'

export type FeedRelayMode = 'direct' | 'relay'

/** A designated relay sensor. */
export interface FeedRelaySensor {
  id: string
  name?: string
  status?: string
  last_seen_at?: string
  can_relay: boolean
  /** Why it cannot relay (the codes of FeedRelayCandidate.reason). */
  reason?: FeedRelayIneligibleReason
  min_version?: string
  online: boolean
  last_served_at?: string
  bytes_today: number
}

/** Why a platform sensor cannot relay. */
export type FeedRelayIneligibleReason =
  'inactive' | 'version_too_old' | 'no_signing_key' | 'relay_off' | 'no_capability'

/** A platform sensor that may (eligible) or may not be designated. */
export interface FeedRelayCandidate {
  id: string
  name: string
  status: string
  last_seen_at?: string
  eligible: boolean
  /** Why it may not relay. */
  reason?: FeedRelayIneligibleReason
  /** The sensor release it reports. */
  version?: string
  /** With version_too_old: the first release with the feed relay. */
  min_version?: string
}

export interface FeedRelayRound {
  phase: string
  status: string
  error_code?: string
  refused?: string
  files: number
  delivered: number
  bytes_delivered: number
  bytes_wanted: number
  claimed_by?: string
  claimed_at?: string
  created_at: string
  delivered_at?: string
}

export interface FeedRelayFeed {
  feed: string
  last?: FeedRelayRound
  last_import?: FeedRelayRound
  current?: FeedRelayRound
  applied_sequence?: number
  published_at?: string
  age_seconds?: number
  stale_reason?: string
  stale_detail?: string
}

/** An open administrator alert (relay_offline, feed_stale:<feed>, round_failed:<feed>:<code>). */
export interface FeedRelayAlert {
  key: string
  since: string
}

export interface FeedRelayStatus {
  mode: FeedRelayMode
  /** Why relay mode cannot be chosen: bundle_dir or no_signer. */
  locked?: string
  version: number
  sensor_ids: string[]
  /** Relay sensors are expected (relay tokens issued on the platform server). */
  bootstrap?: boolean
  /** Relay tokens whose sensor is not designated yet. */
  pending_relays?: number
  /** Relay sensors that enrolled while three were designated: not designated. */
  over_limit?: string[]
  sensors: FeedRelaySensor[]
  feeds: FeedRelayFeed[]
  not_relayed: string[]
  candidates: FeedRelayCandidate[]
  alerts: FeedRelayAlert[]
}

/**
 * How the platform receives its feeds, with the relay's status (any admin).
 * No polling: the status changes over minutes and SWR refreshes it when the
 * page regains focus. `enabled` false asks for nothing (no right to read it).
 */
export function useFeedRelay(enabled = true) {
  return useSWR<FeedRelayStatus>(enabled ? FEED_RELAY : null, adminFetcher)
}

/**
 * Changes the feed delivery (super admin; the API asks for a fresh
 * authenticator code and audits the change). The mode and the relay sensors
 * are saved together.
 */
export function saveFeedRelay(input: {
  mode: FeedRelayMode
  sensor_ids: string[]
  expected_version: number
}) {
  return adminFetch<FeedRelayStatus>(FEED_RELAY, { method: 'PUT', body: input })
}
