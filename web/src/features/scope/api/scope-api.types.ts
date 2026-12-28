/**
 * Scope Configuration API Types
 *
 * Type definitions matching backend API responses for scope configuration
 * Following CTEM (Continuous Threat Exposure Management) Scoping phase
 *
 * The response shapes are GENERATED from the API's OpenAPI spec; only the
 * request inputs and query filters are declared here.
 */
import type {
  ApiResponse,
  Schemas,
  BulkCreateScopeTargetsResponse,
  ScopeBulkOperationResponse,
  ScopeExclusionResponse,
  CheckScopeResponse,
  ScopeStatsResponse,
  ScopeTargetResponse,
  ScopeReplaceResponse,
} from '@/lib/api/generated'

// Types imported from '../types' are used for reference only - actual API values are strings

// ============================================
// Common Types
// ============================================

// Note: These are used for frontend display; actual values come from backend as strings

// ============================================
// API Response Types — GENERATED
//
// Aliases into src/lib/api/generated; nothing here restates a field. The list
// envelopes and PaginationLinks are named schemas on the server, so they are
// aliased rather than re-declared.
// ============================================

export type ApiScopeTarget = ScopeTargetResponse
export type ApiScopeExclusion = ScopeExclusionResponse
export type ApiScopeStats = ScopeStatsResponse
// POST /scope/targets/{id}/replace (and /replace/preview): a pattern
// replacement, done or previewed.
export type ApiScopeReplace = ScopeReplaceResponse

/** Input of a pattern replacement: the new pattern and why. */
export interface ReplaceScopeTargetInput {
  pattern: string
  reason: string
}
// POST /scope/check is a dry run of the active-probe gate (RFC-054 §6.4).
export type ApiCheckScopeResponse = CheckScopeResponse
// POST /scope/targets/bulk: one result per item (RFC-054 §14).
export type ApiBulkScopeTargetsResponse = BulkCreateScopeTargetsResponse
export type BulkOperationResponse = ScopeBulkOperationResponse

export type PaginationLinks = Schemas['internal_infra_http_handler.PaginationLinks']

export type ApiScopeTargetListResponse = ApiResponse<'/scope/targets', 'get'>
export type ApiScopeExclusionListResponse = ApiResponse<'/scope/exclusions', 'get'>

/**
 * Input for checking if a value is in scope
 */
export interface CheckScopeInput {
  targets: string[]
  sensor_preference?: 'auto' | 'tenant' | 'platform'
  tier?: 0 | 1 | 2
  /** Without tier: check at the tier a scan with this scanner probes at (server-side). */
  scanner_name?: string
  /** The scan zone the scan picked: targets are checked inside it alone. */
  scan_zone_id?: string
}

// ============================================
// Input Types
// ============================================

/**
 * Input for creating a new scope target
 */
export interface CreateScopeTargetInput {
  target_type: string
  pattern: string
  description?: string
  priority?: number
  tags?: string[]
  /** Authority statement; required for one-off entries, requests and t2. */
  reason?: string
  /** 1..one_off_max_days: makes the entry a one-off that expires. */
  expires_in_days?: number
  /** Probe ceiling; the organization's default_max_tier when omitted. */
  max_tier?: ScopeTier
  /**
   * Why the entry authorizes probes: ownership (default) or a letter of
   * authorization (RFC-065 §13), named by letter_id. Program entries come
   * from Programs.
   */
  authorization_source?: 'ownership' | 'authorization_letter'
  letter_id?: string
  /** The sensor for a private range that none reaches yet (sensors:zones:write). */
  sensor_id?: string
}

/** One entry of POST /scope/targets/bulk. */
export interface BulkScopeTargetItemInput {
  target_type: string
  pattern: string
}

/** Input of POST /scope/targets/bulk: 1..200 entries, permanent unless expires_in_days is set. */
export interface BulkCreateScopeTargetsInput {
  items: BulkScopeTargetItemInput[]
  /** The sensor for the private ranges that none reaches yet (sensors:zones:write). */
  sensor_id?: string
  reason?: string
  /** refusal_fix when the entries fix the targets a scan refused. */
  origin?: 'refusal_fix'
  /** Every entry of the batch expires after this many days (omitted: permanent). */
  expires_in_days?: number
  /** The deepest probe every entry allows (omitted: the organization's default). */
  max_tier?: 't0' | 't1' | 't2'
}

/** Probe tiers (RFC-036): t0 passive, t1 safe active, t2 intrusive. */
export type ScopeTier = 't0' | 't1' | 't2'

/**
 * Input for updating a scope target. A later or removed expiry, or a higher
 * tier, widens the entry (approver + step-up; it may go back to pending).
 */
export interface UpdateScopeTargetInput {
  description?: string
  priority?: number
  tags?: string[]
  reason?: string
  expires_in_days?: number
  clear_expiry?: boolean
  max_tier?: ScopeTier
  /** Find further names under it. */
  discovery?: boolean
}

/** GET/PUT /scope/settings (RFC-054 §6.3). */
export type ApiScopeSettings = Schemas['internal_infra_http_handler.ScopeSettingsResponse']

export type ScopeOneOffPolicy = 'admins' | 'admins_and_requests' | 'disabled'

/** The longest an intrusive (t2) entry may last (owner-only, RFC-054 §12.4). */
export type ScopeT2MaxDuration = '7d' | '30d' | '90d' | '365d' | 'permanent'

export interface UpdateScopeSettingsInput {
  auto_join_discovered: boolean
  /** A person's confirmation adds the asset's exact scope entry (not under Strict). */
  confirm_adds_to_scope: boolean
  /** Discovered names wait for review outside the inventory (RFC-054 §15). */
  review_before_inventory: boolean
  one_off_targets: ScopeOneOffPolicy
  one_off_max_days: number
  /** null: the default min(1, admins - 1). */
  widening_approvals: number | null
  default_max_tier: 't0' | 't1'
  /**
   * What active scans may do to assets no entry covers (RFC-054 §16); sent
   * only when the API reports it.
   */
  unclassified_scans?: UnclassifiedScans
  /**
   * Addresses in-scope names resolve to (research/425): added automatically
   * when the organization's own network holds them (default), asked for, or
   * never suggested; sent only when the API reports it.
   */
  address_auto_add?: AddressAutoAdd
  /**
   * Automatic coverage (RFC-093): the organization's explicit choice; omitted
   * keeps the stored one (the default is on, except under Strict approval).
   */
  auto_coverage?: boolean
  /** Path discovery of web services on or off (default on); omitted keeps the stored one. */
  path_discovery?: boolean
  /** Info pass of continuous coverage on or off (default on); omitted keeps the stored one. */
  info_coverage?: boolean
  /** Interval of the info pass in days, 7 to 90 (default 30); omitted keeps the stored one. */
  info_coverage_days?: number
  /**
   * A CI trust's new repository entries wait for a verified pipeline run
   * (opt-in, default off); omitted keeps the stored value.
   */
  ci_scope_requires_proof?: boolean
  /**
   * Scope entries on a provider's shared addresses authorize nothing until
   * someone answers them on the Scope page (default on); omitted
   * keeps the stored value.
   */
  hold_provider_entries?: boolean
  /**
   * The widest range one scan target may name, as an IPv4 prefix length
   * (8 to 24; IPv6 gets the same address count). Omitted keeps the stored
   * value (RFC-151).
   */
  max_range_prefix?: number
}

/** The widest range choices of the scope policy (IPv4 prefix lengths). */
export const RANGE_PREFIX_CHOICES = [8, 12, 16, 20, 24] as const

/** The address setting: what happens to addresses in-scope names resolve to. */
export type AddressAutoAdd = 'auto_strong' | 'ask' | 'never'

/** The unclassified-scans setting (RFC-054 §16). */
export type UnclassifiedScans = 'off' | 'low_impact' | 'full'

/** One result of POST /scope/check. */
export type ApiScopeCheckResult = Schemas['internal_infra_http_handler.ScopeCheckResult']
export type ApiScopeCheckRouting = Schemas['internal_infra_http_handler.ScopeCheckRouting']
/** A fix the API offers for a refused target (RFC-054 §6.5). */
export type ApiScopeFix = Schemas['github_com_openctemio_openctem_api_pkg_domain_scope.Fix']

/**
 * Input for creating a scope exclusion
 */
/**
 * Why something is out of scope (research/320): every kind stops scanning;
 * a permanent not_ours or retired exclusion also closes the open findings of
 * what it matches (reopened when it goes).
 */
export type ScopeExclusionKind = 'do_not_scan' | 'not_ours' | 'retired'

export interface CreateScopeExclusionInput {
  exclusion_type: string
  pattern: string
  reason: string
  expires_at?: string
  /** Default do_not_scan. */
  kind?: ScopeExclusionKind
  /** `path` exclusions (RFC-056): the pattern is a host pattern. */
  path_prefix?: string
  /** Methods the path rule blocks; empty blocks every method. */
  methods?: string[]
  /** Confirms closing open critical, P0 or KEV findings (after a 409 EXCLUSION_CLOSES_CRITICAL_FINDINGS). */
  confirm_critical?: boolean
}

/**
 * How a path exclusion may be tested (RFC-056 §5, RFC-054 §6.2):
 * blocked (nothing is sent), read_only (GET and HEAD), allowed (in scope
 * until testing_until).
 */
export type ExclusionTesting = 'blocked' | 'read_only' | 'allowed'

/**
 * The path-exclusion fields of an exclusion response. Declared here until
 * the generated contract carries them (they arrive with the API's path
 * exclusions, #1326).
 */
export interface PathExclusionFields {
  host_pattern?: string
  path_prefix?: string
  methods?: string[]
  testing?: ExclusionTesting
  testing_effective?: ExclusionTesting
  testing_until?: string
  testing_changed_by?: string
  testing_changed_at?: string
}

/** PUT /scope/exclusions/{id}/testing */
export interface SetExclusionTestingInput {
  testing: ExclusionTesting
  testing_until?: string
}

/**
 * Input for updating a scope exclusion
 */
export interface UpdateScopeExclusionInput {
  kind?: ScopeExclusionKind
  reason?: string
  status?: string
  expires_at?: string
}

// ============================================
// Filter Types
// ============================================

export interface ScopeTargetFilters {
  target_type?: string
  status?: string
  search?: string
  page?: number
  per_page?: number
  sort_by?: 'created_at' | 'updated_at' | 'pattern' | 'target_type'
  sort_order?: 'asc' | 'desc'
  /** status_counts: the answer also counts every entry per status. */
  include?: 'status_counts'
  /** Only entries on this provider's shared addresses. */
  provider?: string
}

export interface ScopeExclusionFilters {
  exclusion_type?: string
  status?: string
  search?: string
  page?: number
  per_page?: number
  sort_by?: 'created_at' | 'updated_at' | 'pattern' | 'exclusion_type'
  sort_order?: 'asc' | 'desc'
  /** status_counts: the answer also counts every exclusion per status. */
  include?: 'status_counts'
}

// ============================================
// Bulk Operation Types
// ============================================

export interface BulkDeleteTargetsInput {
  target_ids: string[]
}

export interface BulkDeleteExclusionsInput {
  exclusion_ids: string[]
}

export interface BulkUpdateTargetsInput {
  target_ids: string[]
  update: {
    status?: string
    priority?: number
    add_tags?: string[]
    remove_tags?: string[]
  }
}

// ============================================
// Provider shared addresses (the Scope page card)
// ============================================

/** A scope entry on a provider's shared addresses. */
export interface ApiScopeProviderEntry {
  id: string
  target_type: string
  pattern: string
  origin: string
  status: string
  created_at: string
}

/** An address a person confirmed as the organization's inside a provider's shared range. */
export interface ApiScopeProviderConfirmed {
  asset_id: string
  name: string
  decided_at?: string
}

/** One provider's row of the card. */
export interface ApiScopeProviderGroup {
  provider: string
  class: string
  entry_count: number
  entries: ApiScopeProviderEntry[]
  confirmed: ApiScopeProviderConfirmed[]
  /** `none`: answering for these entries needs access to all assets. */
  change_access?: string
}

/** GET /scope/provider-addresses. */
export interface ApiScopeProviderAddresses {
  dataset_version: string
  /** The hold_provider_entries setting is on: the entries authorize nothing until answered. */
  holding: boolean
  groups: ApiScopeProviderGroup[]
}

/** POST /scope/provider-addresses/move (preview or act). */
export interface ApiScopeProviderMove {
  provider: string
  preview: boolean
  entries: number
  exclusions: number
  existing: number
  entry_ids: string[]
  exclusion_ids: string[]
}

/** POST /scope/provider-addresses/keep. */
export interface ApiScopeProviderKeep {
  provider: string
  kept: ApiScopeProviderEntry[]
}

// ============================================
// Bulk entry changes
// ============================================

/** One action on many entries (POST /scope/targets/bulk/actions). */
export type BulkScopeTargetAction =
  'activate' | 'deactivate' | 'set_max_tier' | 'set_expiry' | 'add_tags' | 'remove_tags'

export interface BulkScopeTargetActionInput {
  action: BulkScopeTargetAction
  target_ids: string[]
  max_tier?: 't0' | 't1' | 't2'
  expires_at?: string
  clear_expiry?: boolean
  tags?: string[]
}

export type ApiBulkScopeTargetActionResponse =
  Schemas['internal_infra_http_handler.BulkScopeTargetActionResponse']
export type ApiBulkScopeTargetActionResult =
  Schemas['internal_infra_http_handler.BulkScopeTargetActionResult']

/** What the preview counts: activate brings assets in; the rest take them out. */
export type BulkScopeTargetPreviewAction = 'activate' | 'deactivate' | 'delete' | 'exclude'

export type ApiBulkScopeTargetPreview =
  Schemas['internal_infra_http_handler.BulkScopeTargetPreviewResponse']

export type ApiScopeProviderCounts =
  Schemas['internal_infra_http_handler.ScopeProviderCountsResponse']

export type ApiScopeReach = Schemas['internal_infra_http_handler.ScopeReachResponse']
