'use client'

import { expectedBody } from '../lib/asset-conflict'
import { OUT_OF_SCOPE_PARAM, type OutOfScopeView } from '@/features/shared/lib/out-of-scope'
import { useCallback, useMemo, useRef } from 'react'
import useSWR from 'swr'
import { get, post, put, del } from '@/lib/api/client'
import { endpoints } from '@/lib/api/endpoints'
import { fetchAdvancedAssets } from '../api/advanced-fetch'
import { IncompleteReadError } from '@/lib/api/incomplete-read'
import { primeView, type ViewResponse } from '@/lib/api/view-prime'
import { isCoverageCause, type CoverageCause } from '../lib/coverage-cause'
import { isInventoryHealthGap, type InventoryHealthGap } from '../lib/inventory-health'
import { isOwnerConfirmationState, type OwnerConfirmationState } from '../lib/owner-confirmation'
import { useTenant } from '@/context/tenant-provider'
import { usePermissions, Permission } from '@/lib/permissions'
import type { RiskRequest } from '../lib/risk-impact'
import type {
  Asset,
  AssetType,
  AssetCategory,
  AssetScope,
  ExposureLevel,
  Criticality,
  ImpactRating,
  CreateAssetInput,
  UpdateAssetInput,
  RepositoryExtension,
  AssetWithRepository,
  CreateRepositoryAssetInput,
  UpdateRepositoryExtensionInput,
  RepoVisibility,
  AssetTechnologyBrief,
  AssetEdge,
  AssetLiveness,
  AssetLivenessState,
} from '../types'

/**
 * Backend paginated response format (matches Go ListResponse struct)
 */
interface BackendListResponse<T> {
  data: T[]
  total: number
  page: number
  per_page: number
  total_pages: number
  links?: {
    self?: string
    first?: string
    prev?: string
    next?: string
    last?: string
  }
  /** More than 10,000 match: `total` is then 10,000. */
  total_capped?: boolean
  text_order?: TextOrder
  /** Where the next page starts, when the list was asked with `cursor`; absent on the last. */
  next_cursor?: string
  /** With out_of_scope=only: how many assets each reason hides. */
  out_of_scope_reasons?: Record<string, number>
}

/**
 * Asset-specific search filters
 * Maps to backend ListAssetsInput struct
 */
export interface AssetSearchFilters {
  // Pagination
  page?: number
  pageSize?: number

  // Filtering
  name?: string
  types?: AssetType[]
  /** Registry lenses (the stored asset_lens), aliases included. */
  lenses?: string[]
  subType?: string
  criticalities?: Criticality[]
  statuses?: ('active' | 'inactive' | 'archived')[]
  scopes?: AssetScope[]
  exposures?: ExposureLevel[]
  tags?: string[]
  /** `all`: an asset must carry every tag of `tags` (default: any of them). */
  tagsMode?: 'any' | 'all'
  /** Leave out assets carrying any of these tags. */
  excludeTags?: string[]

  // Search
  search?: string

  // Risk score range
  minRiskScore?: number
  maxRiskScore?: number

  // Has findings filter
  hasFindings?: boolean

  // Crown jewel filter (the assets.is_crown_jewel column)
  isCrownJewel?: boolean

  // Bug-bounty program assets (RFC-065 §16.5): only = assets a program
  // lists or covers; exclude = leave out the program-only ones.
  programAssets?: string
  /** stale: a class past its freshness window; never: a passive class never observed (RFC-075). */
  freshness?: string
  /** not_resolving: the platform knows the host name does not resolve in DNS; resolving: it does. */
  resolution?: string
  /** covered / uncovered by the coverage ledger: a successful scan in the last 30 days or not. */
  coverage?: 'covered' | 'uncovered'
  /** Uncovered assets whose coverage gap has this cause (the dashboard's coverage causes). */
  coverageCause?: CoverageCause
  /** Inventory health gap: a field its type recommends is empty, or a link it expects is absent. */
  health?: InventoryHealthGap
  /** Owner confirmation: owners were asked and have not answered (due), said it is not theirs (disputed), or either (open). */
  ownerConfirmation?: OwnerConfirmationState
  /** "me": the signed-in person is a primary or secondary owner by name (the Mine view). */
  ownedBy?: 'me'
  /** Assets using any of these technologies (normalised names, RFC-112). */
  technologies?: string[]
  /** Assets with a technology in any of these categories (RFC-112). */
  technologyCategories?: string[]
  /**
   * Narrows `technologies` to one exact version; "" is a version the tools
   * could not tell (the API reads a present, empty technology_version so).
   */
  technologyVersion?: string

  // CTEM inventory filter dimensions (api: all-assets-inventory).
  // All optional; multi-select where an array.
  businessUnitIds?: string[]
  hasOwner?: boolean
  dataClassifications?: string[] // public | internal | confidential | restricted | secret
  isControlPlane?: boolean
  isInternetFacing?: boolean
  environments?: string[] // production | staging | development | testing | dr
  providers?: string[]
  lastSeenBefore?: string // ISO timestamp — assets last seen before this instant
  lastSeenAfter?: string // ISO timestamp — assets last seen after this instant
  // Expiry (properties of format expiry: certificate not_after, domain
  // expires_at) after / before this ISO instant.
  expiresAfter?: string
  expiresBefore?: string
  // Attribution (RFC-036): states, or the aliases unknown / unconfirmed /
  // approved. Empty = no attribution filter (every asset).
  attribution?: string[]
  // Triage (research/124): scope status (in_scope, not_covered, excluded,
  // internal), the attribution rules behind the asset, first seen since.
  scopeStatus?: string[]
  /** The derived monitoring state (monitored, not_monitored, pending_decision, ...). */
  monitoringState?: string[]
  /** Liveness states (unknown, alive, unreachable, unresolvable, gone). */
  liveness?: string[]
  /** Only primary assets: the organization's root domains (the API reads primary=true only). */
  isPrimary?: boolean
  discoveredBy?: string[]
  firstSeenAfter?: string
  firstSeenBefore?: string
  /** Ask each row's triage (attribution and the scan gate's answer). */
  withTriage?: boolean

  // Properties filter: key=value pairs for JSONB containment (server-side)
  propertiesFilter?: Record<string, string[]>

  // Sorting (e.g., "-created_at", "name", "-risk_score")
  sort?: string

  /** List filters the inventory has no control for, under the API's own names (`ip`, `network`...). */
  extra?: Record<string, string>
  /**
   * A filter chips cannot show, as query text. The list then runs the filter
   * document the server made of it (never the text itself).
   */
  advanced?: string

  /** Assets out of scope: the API leaves them out unless this says otherwise. */
  outOfScope?: OutOfScopeView

  // Skip fetching (for lazy loading dialogs)
  skip?: boolean
}

/** What the IP addresses tab shows beside an address (matches Go AssetIPView). */
interface BackendAssetIP {
  network?: string
  names?: string[]
  names_total?: number
  ports?: { port: number; transport?: string; service?: string }[]
  ports_total?: number
}

// Backend asset type mapping (matches Go AssetResponse struct)
interface BackendAsset {
  id: string
  tenant_id?: string
  name: string
  type: string // Backend uses "type" in JSON
  sub_type?: string // Sub-type for consolidated types
  category?: string // Derived category for UI grouping
  provider?: string // SCM provider or asset source
  criticality: string // low, medium, high, critical
  status: string // active, inactive, archived
  scope: string // internal, external, cloud, partner, vendor, shadow
  exposure: string // public, restricted, private, isolated, unknown
  internet_facing?: boolean // exposure public OR reported reachable (one definition)
  // CTEM Scoping CIA impact ratings (api #467). Omitted by the backend when
  // a dimension is unrated (json omitempty), so these are optional here.
  impact_confidentiality?: string // low | moderate | high
  impact_integrity?: string
  impact_availability?: string
  is_control_plane?: boolean // CTEM Scoping: asset governs other assets (api #467)
  is_crown_jewel?: boolean // the assets.is_crown_jewel column
  pending_risk_request?: RiskRequest // a lowering of risk inputs waiting for approval
  /** An address's network, the names resolving to it and its open ports (IP addresses tab). */
  ip?: BackendAssetIP
  system_tags?: string[] // derived from bug-bounty program links; never editable
  program_only?: boolean // came with a program; no own scope covers it
  edge?: AssetEdge // a provider's shared address, or served through one
  triage?: {
    attribution_state: string
    confidence: number
    human_decided: boolean
    scan_allowed: boolean
    scan_blocked_by?: string
    scan_refusal_code?: string
    scope_status?: 'in_scope' | 'not_covered' | 'excluded' | 'internal'
  }
  /** The derived monitoring state (with_triage only). */
  monitoring_state?: string
  risk_score: number // 0-100
  technologies?: { name: string; version?: string; category: string }[]
  risk_scored_at?: string // absent = never scored (with risk_score_pending present)
  risk_score_pending?: boolean // a rescore is queued
  last_scan?: { at?: string | null } // at null = never scanned; absent = not known
  finding_count: number
  finding_severity_counts?: Partial<Record<'critical' | 'high' | 'medium' | 'low' | 'info', number>>
  parent_id?: string
  external_id?: string
  discovery_source?: string
  discovery_tool?: string
  discovered_at?: string
  compliance_scope?: string[]
  data_classification?: string
  pii_data_exposed?: boolean
  phi_data_exposed?: boolean
  sync_status?: string
  last_synced_at?: string
  description?: string
  owner_ref?: string // Free-text owner reference (team / contact / cost center)
  tags?: string[]
  metadata?: Record<string, unknown>
  properties?: Record<string, unknown>
  primary_owner?: { id: string; type: string; name: string; email?: string }
  first_seen: string
  last_seen: string
  lifecycle_paused_until?: string | null
  liveness?: {
    state: string
    reason?: string
    since?: string
    last_checked_at?: string
    last_checked_by?: string
    last_capability?: string
    last_outcome?: string
    last_alive_at?: string
  }
  manual_status_override?: boolean
  out_of_scope_kind?: string
  out_of_scope?: boolean
  created_at: string
  updated_at: string
  repository?: BackendRepositoryExtension
}

// Transform backend asset to frontend format
const LIVENESS_STATES: readonly AssetLivenessState[] = [
  'unknown',
  'alive',
  'unreachable',
  'unresolvable',
  'gone',
]

/** The API liveness block, camelCased; an unknown state reads as unknown. */
export function transformLiveness(l: BackendAsset['liveness']): AssetLiveness | undefined {
  if (!l) return undefined
  const state = (LIVENESS_STATES as readonly string[]).includes(l.state)
    ? (l.state as AssetLivenessState)
    : 'unknown'
  return {
    state,
    reason: l.reason || undefined,
    since: l.since,
    lastCheckedAt: l.last_checked_at,
    lastCheckedBy: l.last_checked_by || undefined,
    lastCapability: l.last_capability,
    lastOutcome: l.last_outcome,
    lastAliveAt: l.last_alive_at,
  }
}

function transformIP(ip: BackendAssetIP | undefined): Asset['ip'] {
  if (!ip) return undefined
  const names = ip.names ?? []
  const ports = ip.ports ?? []
  return {
    network: ip.network || undefined,
    names,
    namesTotal: Math.max(ip.names_total ?? 0, names.length),
    ports,
    portsTotal: Math.max(ip.ports_total ?? 0, ports.length),
  }
}

function transformAsset(backend: BackendAsset): Asset {
  return {
    id: backend.id,
    name: backend.name,
    type: backend.type as AssetType,
    subType: backend.sub_type || undefined,
    category: (backend.category as AssetCategory) || undefined,
    ip: transformIP(backend.ip),
    provider: backend.provider,
    criticality: backend.criticality as Criticality,
    status: backend.status as Asset['status'],
    description: backend.description,
    ownerRef: backend.owner_ref,
    scope: backend.scope as AssetScope,
    exposure: backend.exposure as ExposureLevel,
    isInternetFacing: backend.internet_facing,
    // CIA impact ratings (api #467). Backend omits unrated dimensions, so
    // coerce the empty string to undefined to mean "not rated".
    impactConfidentiality: (backend.impact_confidentiality as ImpactRating) || undefined,
    impactIntegrity: (backend.impact_integrity as ImpactRating) || undefined,
    impactAvailability: (backend.impact_availability as ImpactRating) || undefined,
    isControlPlane: backend.is_control_plane ?? undefined,
    isCrownJewel: backend.is_crown_jewel ?? undefined,
    systemTags: backend.system_tags,
    programOnly: backend.program_only ?? undefined,
    edge: backend.edge,
    monitoringState: backend.monitoring_state || undefined,
    triage: backend.triage
      ? {
          attributionState: backend.triage.attribution_state,
          confidence: backend.triage.confidence,
          humanDecided: backend.triage.human_decided,
          scanAllowed: backend.triage.scan_allowed,
          scanBlockedBy: backend.triage.scan_blocked_by || undefined,
          scanRefusalCode: backend.triage.scan_refusal_code || undefined,
          scopeStatus: backend.triage.scope_status || undefined,
        }
      : undefined,
    riskScore: backend.risk_score,
    // The asset API always sends risk_score_pending; without risk_scored_at
    // the asset was never scored. Other payloads carry neither: unknown.
    riskScored:
      backend.risk_scored_at !== undefined
        ? true
        : backend.risk_score_pending !== undefined
          ? false
          : undefined,
    riskScoredAt: backend.risk_scored_at || undefined,
    riskScorePending: backend.risk_score_pending ?? undefined,
    lastScan: backend.last_scan ?? undefined,
    findingCount: backend.finding_count,
    // Detail fields the API always sent but the transform used to drop, so the
    // detail sheet had nothing to show beyond tags.
    findingSeverityCounts: backend.finding_severity_counts,
    parentId: backend.parent_id || undefined,
    externalId: backend.external_id || undefined,
    discoverySource: backend.discovery_source || undefined,
    discoveryTool: backend.discovery_tool || undefined,
    discoveredAt: backend.discovered_at || undefined,
    complianceScope: backend.compliance_scope?.length ? backend.compliance_scope : undefined,
    dataClassification: backend.data_classification || undefined,
    piiDataExposed: backend.pii_data_exposed,
    phiDataExposed: backend.phi_data_exposed,
    syncStatus: backend.sync_status || undefined,
    lastSyncedAt: backend.last_synced_at || undefined,
    metadata: backend.properties || {},
    technologies: backend.technologies?.map((t) => ({
      name: t.name,
      version: t.version || undefined,
      category: t.category as AssetTechnologyBrief['category'],
    })),
    tags: backend.tags || [],
    primaryOwner: backend.primary_owner
      ? {
          id: backend.primary_owner.id,
          type: backend.primary_owner.type as 'user' | 'group',
          name: backend.primary_owner.name,
          email: backend.primary_owner.email,
        }
      : undefined,
    firstSeen: backend.first_seen,
    lastSeen: backend.last_seen,
    createdAt: backend.created_at,
    updatedAt: backend.updated_at,
    lifecyclePausedUntil: backend.lifecycle_paused_until ?? null,
    liveness: transformLiveness(backend.liveness),
    outOfScopeKind: backend.out_of_scope_kind || undefined,
    outOfScope: backend.out_of_scope || undefined,
    manualStatusOverride: backend.manual_status_override ?? false,
    repository: backend.repository ? transformRepositoryExtension(backend.repository) : undefined,
    pendingRiskRequest: backend.pending_risk_request,
  }
}

// Asset stats from backend - matches /api/v1/assets/stats response
interface BackendAssetStats {
  total: number
  by_type: Record<string, number>
  by_sub_type?: Record<string, number>
  /** Counts keyed "type" or "type/sub_type" (places each row in its registry class). */
  by_type_sub_type?: Record<string, number>
  by_status: Record<string, number>
  by_criticality: Record<string, number>
  crown_jewels_by_criticality?: Record<string, number>
  by_scope: Record<string, number>
  by_exposure: Record<string, number>
  with_findings: number
  risk_score_avg: number
  findings_total: number
  high_risk_count?: number
  metadata_counts?: Record<string, Record<string, number>>
  // CTEM inventory facet counts (api: all-assets-inventory). Optional so a
  // pre-upgrade backend (which omits them) still deserializes cleanly.
  by_data_classification?: Record<string, number>
  by_environment?: Record<string, number>
  by_provider?: Record<string, number>
  by_internet_facing?: Record<string, number> // keys "true" | "false"
  by_has_owner?: Record<string, number> // keys "true" | "false"
  by_control_plane?: Record<string, number> // keys "true" | "false"
  by_business_unit?: Record<string, number> // keys = business_unit id
}

export interface AssetStatsData {
  total: number
  byType: Record<string, number>
  bySubType: Record<string, number>
  byTypeSubType: Record<string, number>
  byStatus: Record<string, number>
  byCriticality: Record<string, number>
  /** Crown jewels per own criticality; a crown jewel counts as critical. */
  crownJewelsByCriticality?: Record<string, number>
  byScope: Record<string, number>
  byExposure: Record<string, number>
  withFindings: number
  averageRiskScore: number
  totalFindings: number
  highRiskCount: number
  /** Server-side metadata property counts. Key=field, Value=map[value]count */
  metadataCounts: Record<string, Record<string, number>>
  // CTEM inventory facet counts (api: all-assets-inventory).
  byDataClassification: Record<string, number>
  byEnvironment: Record<string, number>
  byProvider: Record<string, number>
  byInternetFacing: Record<string, number> // keys "true" | "false"
  byHasOwner: Record<string, number> // keys "true" | "false"
  byControlPlane: Record<string, number> // keys "true" | "false"
  byBusinessUnit: Record<string, number> // keys = business_unit id
}

function transformAssetStats(backend: BackendAssetStats): AssetStatsData {
  return {
    total: backend.total || 0,
    byType: backend.by_type || {},
    bySubType: backend.by_sub_type || {},
    byTypeSubType: backend.by_type_sub_type || {},
    byStatus: backend.by_status || {},
    byCriticality: backend.by_criticality || {},
    crownJewelsByCriticality: backend.crown_jewels_by_criticality || {},
    byScope: backend.by_scope || {},
    byExposure: backend.by_exposure || {},
    withFindings: backend.with_findings || 0,
    averageRiskScore: backend.risk_score_avg || 0,
    totalFindings: backend.findings_total || 0,
    highRiskCount: backend.high_risk_count || 0,
    metadataCounts: backend.metadata_counts || {},
    byDataClassification: backend.by_data_classification || {},
    byEnvironment: backend.by_environment || {},
    byProvider: backend.by_provider || {},
    byInternetFacing: backend.by_internet_facing || {},
    byHasOwner: backend.by_has_owner || {},
    byControlPlane: backend.by_control_plane || {},
    byBusinessUnit: backend.by_business_unit || {},
  }
}

// Backend repository extension type (matches Go RepositoryExtensionResponse struct)
interface BackendRepositoryExtension {
  asset_id: string
  repo_id?: string
  full_name: string
  scm_organization?: string
  clone_url?: string
  web_url?: string
  ssh_url?: string
  default_branch?: string
  visibility: string
  language?: string
  languages?: Record<string, number>
  topics?: string[]
  stars: number
  forks: number
  watchers: number
  open_issues: number
  contributors_count: number
  size_kb: number
  branch_count: number
  protected_branch_count: number
  component_count: number
  vulnerable_component_count: number
  finding_count: number
  scan_enabled: boolean
  scan_schedule?: string
  last_scanned_at?: string
  repo_created_at?: string
  repo_updated_at?: string
  repo_pushed_at?: string
}

// Transform backend repository extension to frontend format
function transformRepositoryExtension(backend: BackendRepositoryExtension): RepositoryExtension {
  return {
    assetId: backend.asset_id,
    repoId: backend.repo_id,
    fullName: backend.full_name,
    scmOrganization: backend.scm_organization,
    cloneUrl: backend.clone_url,
    webUrl: backend.web_url,
    sshUrl: backend.ssh_url,
    defaultBranch: backend.default_branch,
    visibility: backend.visibility as RepoVisibility,
    language: backend.language,
    languages: backend.languages,
    topics: backend.topics,
    stars: backend.stars,
    forks: backend.forks,
    watchers: backend.watchers,
    openIssues: backend.open_issues,
    contributorsCount: backend.contributors_count,
    sizeKb: backend.size_kb,
    branchCount: backend.branch_count,
    protectedBranchCount: backend.protected_branch_count,
    componentCount: backend.component_count,
    vulnerableComponentCount: backend.vulnerable_component_count,
    findingCount: backend.finding_count,
    scanEnabled: backend.scan_enabled,
    scanSchedule: backend.scan_schedule,
    lastScannedAt: backend.last_scanned_at,
    repoCreatedAt: backend.repo_created_at,
    repoUpdatedAt: backend.repo_updated_at,
    repoPushedAt: backend.repo_pushed_at,
  }
}

// Backend asset with repository response (matches Go AssetWithRepositoryResponse struct)
interface BackendAssetWithRepository extends BackendAsset {
  repository?: BackendRepositoryExtension
}

// Transform backend asset with repository to frontend format
function transformAssetWithRepository(backend: BackendAssetWithRepository): AssetWithRepository {
  return {
    ...transformAsset(backend),
    repository: backend.repository ? transformRepositoryExtension(backend.repository) : undefined,
  }
}

/**
 * Build query params from AssetSearchFilters
 * Converts frontend filter format to backend query string
 */
export function buildAssetQueryParams(filters?: AssetSearchFilters): Record<string, string> {
  if (!filters) return {}

  const params: Record<string, string> = {}
  const list = (name: string, values: readonly string[] | undefined) => {
    if (values?.length) params[name] = values.join(',')
  }
  const flag = (name: string, value: boolean | undefined) => {
    if (value !== undefined) params[name] = String(value)
  }

  // Pagination
  if (filters.page) params.page = String(filters.page)
  if (filters.pageSize) params.per_page = String(filters.pageSize)

  // The API's own parameter names (the list query contract); arrays are comma lists.
  if (filters.name) params.name = filters.name
  list('type', filters.types)
  list('lens', filters.lenses)
  if (filters.subType) params.sub_type = filters.subType
  list('criticality', filters.criticalities)
  list('status', filters.statuses)
  list('scope', filters.scopes)
  list('exposure', filters.exposures)
  // "Every tag" is its own parameter; the other tag filter is any-of.
  list(filters.tagsMode === 'all' ? 'tag_all' : 'tag', filters.tags)
  list('tag_not', filters.excludeTags)

  // Properties filter (JSONB key:value pairs, multi-value per key)
  if (filters.propertiesFilter && Object.keys(filters.propertiesFilter).length > 0) {
    params.properties = Object.entries(filters.propertiesFilter)
      .flatMap(([k, vals]) => vals.map((v) => `${k}:${v}`))
      .join(',')
  }

  // Search
  if (filters.search) params.q = filters.search

  // Risk score range
  if (filters.minRiskScore !== undefined) params.risk_score_gte = String(filters.minRiskScore)
  if (filters.maxRiskScore !== undefined) params.risk_score_lte = String(filters.maxRiskScore)

  flag('has_findings', filters.hasFindings)
  flag('crown_jewel', filters.isCrownJewel)

  // Primary assets (root domains); there is no "not primary" filter
  if (filters.isPrimary) params.primary = 'true'

  // Bug-bounty program assets
  if (filters.programAssets) params.program_assets = filters.programAssets
  if (filters.freshness === 'stale' || filters.freshness === 'never')
    params.freshness = filters.freshness
  if (filters.resolution === 'not_resolving' || filters.resolution === 'resolving')
    params.resolution = filters.resolution
  if (filters.coverage === 'covered' || filters.coverage === 'uncovered')
    params.coverage = filters.coverage
  if (filters.coverageCause && isCoverageCause(filters.coverageCause))
    params.coverage_cause = filters.coverageCause
  if (filters.health && isInventoryHealthGap(filters.health)) params.health = filters.health
  if (filters.ownerConfirmation && isOwnerConfirmationState(filters.ownerConfirmation))
    params.owner_confirmation = filters.ownerConfirmation
  if (filters.ownedBy === 'me') params.owned_by = 'me'
  list('technology', filters.technologies)
  list('technology_category', filters.technologyCategories)
  if (filters.technologyVersion !== undefined && filters.technologies?.length)
    params.technology_version = filters.technologyVersion

  // CTEM inventory dimensions
  list('business_unit', filters.businessUnitIds)
  flag('has_owner', filters.hasOwner)
  list('data_classification', filters.dataClassifications)
  flag('control_plane', filters.isControlPlane)
  flag('internet_facing', filters.isInternetFacing)
  list('environment', filters.environments)
  list('provider', filters.providers)
  if (filters.lastSeenBefore) params.last_seen_lte = filters.lastSeenBefore
  if (filters.lastSeenAfter) params.last_seen_gte = filters.lastSeenAfter
  if (filters.expiresAfter) params.expires_gt = filters.expiresAfter
  if (filters.expiresBefore) params.expires_lt = filters.expiresBefore
  list('attribution', filters.attribution)
  list('scope_status', filters.scopeStatus)
  list('monitoring_state', filters.monitoringState)
  list('liveness', filters.liveness)
  list('discovered_by', filters.discoveredBy)
  if (filters.firstSeenAfter) params.created_at_gte = filters.firstSeenAfter
  if (filters.firstSeenBefore) params.created_at_lte = filters.firstSeenBefore
  if (filters.withTriage) params.with_triage = 'true'
  if (filters.outOfScope && filters.outOfScope !== 'exclude')
    params[OUT_OF_SCOPE_PARAM] = filters.outOfScope

  // The list's other registry fields (ip, network, port...), as the API names them.
  for (const [k, v] of Object.entries(filters.extra ?? {})) {
    if (v !== '' && !(k in params)) params[k] = v
  }

  // A filter chips cannot show: the list runs its checked document.
  if (filters.advanced) params.fq = filters.advanced

  // Sorting
  if (filters.sort) params.sort = filters.sort

  return params
}

/**
 * One page of the asset list for a list URL: a filter chips cannot show
 * (`fq`) runs as its checked document, anything else is the plain list.
 */
function fetchAssetPage(url: string): Promise<BackendListResponse<BackendAsset>> {
  return /[?&]fq=/.test(url)
    ? fetchAdvancedAssets<BackendListResponse<BackendAsset>>(url)
    : get<BackendListResponse<BackendAsset>>(url)
}

/** The most assets one walk reads. */
export const ALL_ASSETS_LIMIT = 50_000
/** The API's largest page. */
const WALK_PAGE_SIZE = 100

/** `bytes`: "B" before "a"; `language`: "a" before "B". It depends on the database. */
export type TextOrder = 'bytes' | 'language'

export interface AssetWalk {
  assets: Asset[]
  /** The walk stopped at its limit: more assets match. */
  limited: boolean
  /** How the list sorts text, as the first page says. */
  textOrder?: TextOrder
}

function assetPageUrl(params: Record<string, string>): string {
  return `/api/v1/assets?${new URLSearchParams(params).toString()}`
}

/**
 * Every asset the filters match, newest first, for a file that must hold them
 * all. It follows the API's cursor to the end: page numbers and totals stop at
 * 10,000. The cursor goes by id, which never changes, so an asset added,
 * deleted or seen again meanwhile neither repeats nor drops another one. Page,
 * page size and sort of the filters are ignored. A page that fails ends the
 * walk with an IncompleteReadError.
 */
export async function fetchAllAssets(
  filters?: AssetSearchFilters,
  limit = ALL_ASSETS_LIMIT
): Promise<AssetWalk> {
  const params = buildAssetQueryParams({ ...filters, pageSize: WALK_PAGE_SIZE, sort: '-id' })
  delete params.page
  const assets: Asset[] = []
  let total = 0
  let totalCapped = false
  let textOrder: TextOrder | undefined
  let cursor: string | undefined = ''
  while (cursor !== undefined) {
    let resp: BackendListResponse<BackendAsset>
    try {
      resp = await fetchAssetPage(assetPageUrl({ ...params, cursor }))
    } catch (cause) {
      if (assets.length === 0) throw cause
      throw new IncompleteReadError(assets.length, total, totalCapped, { cause })
    }
    textOrder ??= resp.text_order
    const rows = resp.data ?? []
    // Rows past the limit, not only a next page, prove that something is left out.
    if (assets.length + rows.length > limit) {
      assets.push(...rows.slice(0, limit - assets.length).map(transformAsset))
      return { assets, limited: true, textOrder }
    }
    assets.push(...rows.map(transformAsset))
    total = resp.total ?? 0
    totalCapped = resp.total_capped === true
    cursor = resp.next_cursor || undefined
  }
  return { assets, limited: false, textOrder }
}

/**
 * The first `max` assets in the list's own order, and how many match. For a
 * selection with a limit, not for an export; `max` is at most 10,000.
 */
export async function fetchFirstAssets(
  filters: AssetSearchFilters,
  max: number
): Promise<{ assets: Asset[]; total: number; totalCapped: boolean }> {
  const assets: Asset[] = []
  for (let page = 1; ; page++) {
    const resp = await fetchAssetPage(
      assetPageUrl(buildAssetQueryParams({ ...filters, page, pageSize: WALK_PAGE_SIZE }))
    )
    assets.push(...(resp.data ?? []).map(transformAsset))
    if (assets.length >= max || page >= (resp.total_pages || 1)) {
      return {
        assets: assets.slice(0, max),
        total: resp.total,
        totalCapped: resp.total_capped === true,
      }
    }
  }
}

/**
 * Hook to fetch paginated assets list
 * Only fetches if user has assets:read permission
 */
/** The request (and cache key) `useAssets` sends for these filters. */
export function assetListKey(filters?: AssetSearchFilters): string {
  const queryParams = buildAssetQueryParams(filters)
  const queryString =
    Object.keys(queryParams).length > 0 ? '?' + new URLSearchParams(queryParams).toString() : ''
  return `/api/v1/assets${queryString}`
}

export function useAssets(filters?: AssetSearchFilters) {
  const { currentTenant } = useTenant()
  const { can } = usePermissions()
  const canReadAssets = can(Permission.AssetsRead)

  const key = assetListKey(filters)

  // Only fetch if user has permission, tenant context, and not skipped
  const shouldFetch = currentTenant && canReadAssets && !filters?.skip

  // Use stable string key (queryString) instead of object reference to prevent cache bloat
  const { data, error, isLoading, mutate } = useSWR<BackendListResponse<BackendAsset>>(
    shouldFetch ? key : null,
    () => fetchAssetPage(key),
    {
      revalidateOnFocus: false,
      dedupingInterval: 10000,
    }
  )

  const memoizedResult = useMemo(
    () => ({
      assets: data?.data?.map(transformAsset) || [],
      total: data?.total || 0,
      /** More than 10,000 match: `total` is then 10,000 (shown as "10,000+"). */
      totalCapped: data?.total_capped === true,
      outOfScopeReasons: data?.out_of_scope_reasons,
      page: data?.page || 1,
      pageSize: data?.per_page || 20,
      totalPages: data?.total_pages || 1,
      isLoading: shouldFetch ? isLoading : false,
      /** True once a response arrived (false while the tenant or the
       * permissions are still loading and nothing was requested yet). */
      hasLoaded: data !== undefined,
      isError: !!error,
      error,
      mutate,
    }),
    [data, shouldFetch, isLoading, error, mutate]
  )

  return memoizedResult
}

/**
 * Hook to fetch a single asset by ID
 * Only fetches if user has assets:read permission
 */
export function useAsset(assetId: string | null) {
  const { currentTenant } = useTenant()
  const { can } = usePermissions()
  const canReadAssets = can(Permission.AssetsRead)

  // Only fetch if user has permission and tenant context
  const shouldFetch = assetId && currentTenant && canReadAssets

  const { data, error, isLoading, mutate } = useSWR<BackendAsset>(
    // The endpoint URL, so a mutate() of the asset URL reaches this cache.
    shouldFetch ? endpoints.assets.get(assetId!) : null,
    (url: string) => get<BackendAsset>(url),
    {
      revalidateOnFocus: false,
    }
  )

  return {
    asset: data ? transformAsset(data) : null,
    isLoading: shouldFetch ? isLoading : false,
    error,
    mutate,
  }
}

/** The asset page's view: the asset and its panels' reads in one response. */
export function assetViewEndpoint(assetId: string): string {
  return `${endpoints.assets.get(assetId)}/view`
}

/**
 * The asset page's asset (research/335). The first load of each asset the
 * page shows asks GET /assets/{id}/view, which answers the asset and the
 * reads of the page's panels in one response, and primes those answers
 * (src/lib/api/view-prime.ts): the asset and every panel then read their own
 * URL as before and get the view's answer without another request. Later
 * reads (a refresh after a save) go to their endpoints. When the view fails,
 * the page loads as it did before it.
 */
export function useAssetPage(assetId: string | null) {
  const { currentTenant } = useTenant()
  const { can } = usePermissions()
  const shouldFetch = assetId && currentTenant && can(Permission.AssetsRead)
  // Assets this page already loaded through the view.
  const viewed = useRef(new Set<string>())
  const fetcher = useCallback(
    async (url: string): Promise<BackendAsset> => {
      if (assetId && !viewed.current.has(assetId)) {
        viewed.current.add(assetId)
        try {
          primeView(await get<ViewResponse>(assetViewEndpoint(assetId)))
        } catch {
          // The asset and its panels are read one by one, as without a view.
        }
      }
      return get<BackendAsset>(url)
    },
    [assetId]
  )
  const { data, error, isLoading, mutate } = useSWR<BackendAsset>(
    // The endpoint URL, so a mutate() of the asset URL reaches this cache.
    shouldFetch ? endpoints.assets.get(assetId!) : null,
    fetcher,
    { revalidateOnFocus: false }
  )
  return {
    asset: data ? transformAsset(data) : null,
    isLoading: shouldFetch ? isLoading : false,
    error,
    mutate,
  }
}

/**
 * Hook to fetch assets by type
 */
export function useAssetsByType(
  type: AssetType,
  additionalFilters?: Omit<AssetSearchFilters, 'types'>
) {
  const { assets, total, isLoading, isError, error, mutate, totalPages, page, pageSize } =
    useAssets({
      types: [type],
      ...additionalFilters,
    })

  return {
    assets,
    total,
    totalPages,
    page,
    pageSize,
    isLoading,
    isError,
    error,
    mutate,
  }
}

/**
 * Fetch a single asset by ID (non-hook variant of useAsset).
 *
 * Use this from event handlers / callbacks where you cannot call hooks
 * conditionally. Example: clicking a related asset in the relationships
 * tab needs to swap the parent sheet's selectedAsset, but the click
 * handler isn't a render path so it can't useSWR.
 */
export async function getAsset(assetId: string): Promise<Asset> {
  const response = await get<BackendAsset>(endpoints.assets.get(assetId))
  return transformAsset(response)
}

/**
 * Create a new asset
 */
export async function createAsset(input: CreateAssetInput): Promise<Asset> {
  const response = await post<BackendAsset>(endpoints.assets.create(), {
    name: input.name,
    type: input.type,
    sub_type: input.subType || undefined,
    criticality: input.criticality || 'medium', // Default to medium if not specified
    description: input.description,
    scope: input.scope || 'internal',
    exposure: input.exposure || 'unknown',
    // CIA impact ratings (api #467). Send undefined (omitted) when unrated so
    // the backend leaves the dimension unset rather than storing an empty rating.
    impact_confidentiality: input.impactConfidentiality || undefined,
    impact_integrity: input.impactIntegrity || undefined,
    impact_availability: input.impactAvailability || undefined,
    owner_ref: input.ownerRef,
    tags: input.tags,
    // Per-type fields collected by the form live in `metadata`; the backend
    // stores them under `properties`. Without this they were silently dropped.
    properties: editableProperties(input.metadata),
  })
  return transformAsset(response)
}

/**
 * Property keys the API owns: the crown-jewel flag and business impact (set
 * through PATCH /assets/{id}/crown-jewel), aliases (written on rename) and the
 * discovery fields. The API refuses a PUT that changes them through
 * `properties`, so they are never echoed back from a loaded asset.
 */
export const RESERVED_PROPERTY_KEYS: ReadonlySet<string> = new Set([
  'is_crown_jewel',
  'business_impact_score',
  'business_impact_notes',
  'aliases',
  'discovery_source',
  'discovery_tool',
])

/** `metadata` without the API-owned keys, or undefined when nothing is left. */
export function editableProperties(
  metadata: Record<string, unknown> | undefined
): Record<string, unknown> | undefined {
  if (!metadata) return undefined
  const out = Object.fromEntries(
    Object.entries(metadata).filter(([k]) => !RESERVED_PROPERTY_KEYS.has(k) && !k.startsWith('__'))
  )
  return Object.keys(out).length > 0 ? out : undefined
}

/**
 * Update an existing asset
 */
export async function updateAsset(assetId: string, input: UpdateAssetInput): Promise<Asset> {
  const response = await put<BackendAsset>(endpoints.assets.update(assetId), {
    name: input.name,
    criticality: input.criticality,
    description: input.description,
    scope: input.scope,
    exposure: input.exposure,
    // CIA impact ratings (api #467). The backend uses a *string pointer with
    // omitempty: an empty string clears the rating; undefined (key omitted by
    // JS) leaves it unchanged.
    impact_confidentiality: input.impactConfidentiality,
    impact_integrity: input.impactIntegrity,
    impact_availability: input.impactAvailability,
    owner_ref: input.ownerRef,
    // A change, never the whole list: tags stored since this copy was
    // loaded (a sensor's, an import's, another person's) stay.
    tags_add: input.tagsAdd?.length ? input.tagsAdd : undefined,
    tags_remove: input.tagsRemove?.length ? input.tagsRemove : undefined,
    risk_change_reason: input.riskChangeReason,
    expected: expectedBody(input.expected),
    // Per-type form fields live in `metadata`; backend merges them into
    // `properties` (preserving the keys it does not send). API-owned keys are
    // left out: a stale copy of them would be refused.
    properties: editableProperties(input.metadata),
  })
  return transformAsset(response)
}

/** At most this many assets per bulk tag request (the API's limit). */
export const BULK_TAGS_BATCH = 100

export interface BulkTagsResult {
  updated: number
  unchanged: number
  failed: number
}

/**
 * Add and remove tags on many assets (any number: sent 100 at a time). The
 * API applies the change to each asset's stored tags; no other tag and no
 * other field changes. A batch the API refuses as a whole counts as failed.
 */
export async function bulkChangeAssetTags(
  assetIds: string[],
  change: { add?: string[]; remove?: string[] }
): Promise<BulkTagsResult> {
  const total: BulkTagsResult = { updated: 0, unchanged: 0, failed: 0 }
  for (let i = 0; i < assetIds.length; i += BULK_TAGS_BATCH) {
    const batch = assetIds.slice(i, i + BULK_TAGS_BATCH)
    try {
      const r = await post<BulkTagsResult>(endpoints.assets.bulkTags(), {
        asset_ids: batch,
        add: change.add ?? [],
        remove: change.remove ?? [],
      })
      total.updated += r.updated
      total.unchanged += r.unchanged
      total.failed += r.failed
    } catch (err) {
      if (i === 0) throw err
      total.failed += batch.length
    }
  }
  return total
}

/**
 * Delete an asset
 */
export async function deleteAsset(assetId: string): Promise<void> {
  await del(endpoints.assets.delete(assetId))
}

/** Why a deleted asset did not come back. */
export type RestoreFailure = 'not_found' | 'name_in_use' | 'limit_reached' | 'error'

export interface RestoreDeletedResult {
  /** left_out: links that did not come back because their other end is gone. */
  restored: { id: string; name: string; left_out: number }[]
  failed: { id: string; reason: RestoreFailure }[]
}

/** Undoes the delete of assets (at most 100 per call). */
export async function restoreDeletedAssets(assetIds: string[]): Promise<RestoreDeletedResult> {
  return post<RestoreDeletedResult>(endpoints.assets.bulkRestore(), { asset_ids: assetIds })
}

/**
 * Bulk delete multiple assets (5 at a time). Throws when any delete fails,
 * including an asset refused because it has findings; use
 * bulkDeleteAssetsSafely (features/assets/lib/safe-delete) to get which were
 * deleted, refused or failed.
 */
export async function bulkDeleteAssets(assetIds: string[]): Promise<void> {
  const BATCH_SIZE = 5
  const failedIds: string[] = []

  for (let i = 0; i < assetIds.length; i += BATCH_SIZE) {
    const batch = assetIds.slice(i, i + BATCH_SIZE)
    const results = await Promise.allSettled(batch.map((id) => del(endpoints.assets.delete(id))))
    results.forEach((result, idx) => {
      if (result.status === 'rejected') {
        failedIds.push(batch[idx])
      }
    })
  }

  if (failedIds.length > 0) {
    throw new Error(`Failed to delete ${failedIds.length} of ${assetIds.length} assets`)
  }
}

/**
 * Hook for asset stats (uses dedicated /api/v1/assets/stats endpoint)
 * This provides comprehensive cached asset statistics with all breakdowns
 * Only fetches if user has assets:read permission
 *
 * Optionally filter by asset types, lenses, tags and sub-type. The filters
 * mirror the List endpoint semantics so the stats card always reflects
 * whatever the user has filtered to in the table (e.g. type=host AND
 * tag=production). `countBy` names property keys to count the values of.
 * `attribution` takes the list's ?attribution= values (the server applies the
 * list's own field), so a count equals the total of the list it opens; pass
 * INVENTORY_ATTRIBUTION for "the inventory" as the asset list shows it.
 */
export interface AssetStatsQuery {
  types?: string[]
  lenses?: string[]
  tags?: string[]
  subType?: string
  countBy?: string[]
  attribution?: string[]
  outOfScope?: OutOfScopeView
}

export function useAssetStats({
  types,
  lenses,
  tags,
  subType,
  countBy,
  attribution,
  outOfScope,
}: AssetStatsQuery = {}) {
  const { currentTenant } = useTenant()
  const { can } = usePermissions()
  const canReadAssets = can(Permission.AssetsRead)

  // Only fetch if user has permission and tenant context
  const shouldFetch = currentTenant && canReadAssets

  const params = new URLSearchParams()
  if (types && types.length > 0) params.set('types', types.join(','))
  if (lenses && lenses.length > 0) params.set('lenses', lenses.join(','))
  if (tags && tags.length > 0) params.set('tags', tags.join(','))
  if (subType) params.set('sub_type', subType)
  if (countBy && countBy.length > 0) params.set('count_by', countBy.join(','))
  if (attribution && attribution.length > 0) params.set('attribution', attribution.join(','))
  if (outOfScope && outOfScope !== 'exclude') params.set(OUT_OF_SCOPE_PARAM, outOfScope)
  const queryString = params.toString()
  const querySuffix = queryString ? `?${queryString}` : ''
  // Keyed by the endpoint URL (shared with every reader, and the dashboard
  // overview hands its answer over under it).
  const cacheKey = shouldFetch ? `${endpoints.assets.stats()}${querySuffix}` : null

  const { data, error, isLoading, mutate } = useSWR<BackendAssetStats>(
    cacheKey,
    (url: string) => get<BackendAssetStats>(url),
    {
      revalidateOnFocus: false,
      dedupingInterval: 30000,
    }
  )

  const emptyStats: AssetStatsData = {
    total: 0,
    byType: {},
    bySubType: {},
    byTypeSubType: {},
    byStatus: {},
    byCriticality: {},
    byScope: {},
    byExposure: {},
    withFindings: 0,
    averageRiskScore: 0,
    totalFindings: 0,
    highRiskCount: 0,
    metadataCounts: {},
    byDataClassification: {},
    byEnvironment: {},
    byProvider: {},
    byInternetFacing: {},
    byHasOwner: {},
    byControlPlane: {},
    byBusinessUnit: {},
  }

  return {
    stats: data ? transformAssetStats(data) : emptyStats,
    isLoading: shouldFetch ? isLoading : false,
    error,
    mutate,
  }
}

// ============================================
// REPOSITORY EXTENSION HOOKS
// ============================================

/**
 * Hook to fetch an asset with its repository extension
 * Only fetches if user has assets:read permission
 */
export function useAssetWithRepository(assetId: string | null) {
  const { currentTenant } = useTenant()
  const { can } = usePermissions()
  const canReadAssets = can(Permission.AssetsRead)

  // Only fetch if user has permission and tenant context
  const shouldFetch = assetId && currentTenant && canReadAssets

  const { data, error, isLoading, mutate } = useSWR<BackendAssetWithRepository>(
    shouldFetch ? endpoints.assets.getFull(assetId!) : null,
    (url: string) => get<BackendAssetWithRepository>(url),
    {
      revalidateOnFocus: false,
    }
  )

  return {
    asset: data ? transformAssetWithRepository(data) : null,
    isLoading: shouldFetch ? isLoading : false,
    error,
    mutate,
  }
}

/**
 * Hook to fetch just the repository extension for an asset
 * Only fetches if user has assets:read permission
 */
export function useRepositoryExtension(assetId: string | null) {
  const { currentTenant } = useTenant()
  const { can } = usePermissions()
  const canReadAssets = can(Permission.AssetsRead)

  // Only fetch if user has permission and tenant context
  const shouldFetch = assetId && currentTenant && canReadAssets

  const { data, error, isLoading, mutate } = useSWR<BackendRepositoryExtension>(
    shouldFetch ? endpoints.assets.getRepository(assetId!) : null,
    (url: string) => get<BackendRepositoryExtension>(url),
    {
      revalidateOnFocus: false,
    }
  )

  return {
    repository: data ? transformRepositoryExtension(data) : null,
    isLoading: shouldFetch ? isLoading : false,
    error,
    mutate,
  }
}

/**
 * Hook to fetch repository assets (assets with type="repository")
 */
export function useRepositoryAssets(additionalFilters?: Omit<AssetSearchFilters, 'types'>) {
  return useAssetsByType('repository', additionalFilters)
}

/**
 * Create a repository asset (creates both asset and repository extension)
 */
export async function createRepositoryAsset(
  input: CreateRepositoryAssetInput
): Promise<AssetWithRepository> {
  const response = await post<BackendAssetWithRepository>(endpoints.assets.createRepository(), {
    // Asset fields
    name: input.name,
    criticality: input.criticality || 'medium',
    scope: input.scope || 'internal',
    exposure: input.exposure || 'unknown',
    description: input.description,
    tags: input.tags,
    // Repository extension fields
    provider: input.provider,
    external_id: input.externalId,
    repo_id: input.repoId,
    full_name: input.fullName,
    scm_organization: input.scmOrganization,
    clone_url: input.cloneUrl,
    web_url: input.webUrl,
    ssh_url: input.sshUrl,
    default_branch: input.defaultBranch,
    visibility: input.visibility || 'private',
    language: input.language,
    languages: input.languages,
    topics: input.topics,
    stars: input.stars,
    forks: input.forks,
    watchers: input.watchers,
    open_issues: input.openIssues,
    size_kb: input.sizeKb,
    scan_enabled: input.scanEnabled,
    scan_schedule: input.scanSchedule,
    repo_created_at: input.repoCreatedAt,
    repo_updated_at: input.repoUpdatedAt,
    repo_pushed_at: input.repoPushedAt,
  })
  return transformAssetWithRepository(response)
}

/**
 * Update a repository extension
 */
export async function updateRepositoryExtension(
  assetId: string,
  input: UpdateRepositoryExtensionInput
): Promise<RepositoryExtension> {
  const response = await put<BackendRepositoryExtension>(
    endpoints.assets.updateRepository(assetId),
    {
      full_name: input.fullName,
      scm_organization: input.scmOrganization,
      clone_url: input.cloneUrl,
      web_url: input.webUrl,
      ssh_url: input.sshUrl,
      default_branch: input.defaultBranch,
      visibility: input.visibility,
      language: input.language,
      languages: input.languages,
      topics: input.topics,
      stars: input.stars,
      forks: input.forks,
      watchers: input.watchers,
      open_issues: input.openIssues,
      size_kb: input.sizeKb,
      scan_enabled: input.scanEnabled,
      scan_schedule: input.scanSchedule,
      repo_created_at: input.repoCreatedAt,
      repo_updated_at: input.repoUpdatedAt,
      repo_pushed_at: input.repoPushedAt,
    }
  )
  return transformRepositoryExtension(response)
}

// ============================================
// ASSET STATUS OPERATIONS
// ============================================

/**
 * Activate an asset (set status to active)
 */
export async function activateAsset(assetId: string): Promise<Asset> {
  const response = await post<BackendAsset>(endpoints.assets.activate(assetId), {})
  return transformAsset(response)
}

/**
 * Deactivate an asset (set status to inactive)
 */
export async function deactivateAsset(assetId: string): Promise<Asset> {
  const response = await post<BackendAsset>(endpoints.assets.deactivate(assetId), {})
  return transformAsset(response)
}

/**
 * Archive an asset (set status to archived)
 */
export async function archiveAsset(assetId: string): Promise<Asset> {
  const response = await post<BackendAsset>(endpoints.assets.archive(assetId), {})
  return transformAsset(response)
}

// ============================================
// GROUP BY NETWORK
// ============================================

/** One network of the group by network (GET /assets/networks) and how many addresses it holds. */
export interface AssetNetworkCount {
  network: string
  count: number
}

/** Params of the list URL that are not part of the filter. */
const NETWORK_SKIP = new Set(['page', 'per_page', 'sort', 'with_triage', 'cursor'])

/**
 * The networks (the /24 of IPv4, the /64 of IPv6) of the addresses a filter
 * lists, most addresses first, at most 500 (`capped` when there are more). Same
 * parameters as the list; not available for a filter given as query text.
 */
export function useAssetNetworks(filters: AssetSearchFilters, enabled: boolean) {
  const { currentTenant } = useTenant()
  const { can } = usePermissions()
  const params = buildAssetQueryParams(filters)
  const search = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) if (!NETWORK_SKIP.has(k)) search.set(k, v)
  const key =
    enabled && currentTenant && can(Permission.AssetsRead) && !params.fq
      ? `/api/v1/assets/networks?${search.toString()}`
      : null
  const { data, error, isLoading, mutate } = useSWR<{
    data?: AssetNetworkCount[]
    capped?: boolean
  }>(key, (url: string) => get<{ data?: AssetNetworkCount[]; capped?: boolean }>(url), {
    revalidateOnFocus: false,
    dedupingInterval: 10000,
  })
  return {
    networks: data?.data ?? [],
    capped: data?.capped === true,
    isLoading: key ? isLoading : false,
    isError: !!error,
    mutate,
  }
}
