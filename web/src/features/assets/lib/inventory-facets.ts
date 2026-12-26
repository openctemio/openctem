/**
 * Facet + quick-preset definitions for the unified All-Assets inventory.
 *
 * Facets are grouped the way a CTEM analyst reasons about scope — Kind /
 * Business / Exposure / Lifecycle — rather than by data type. Each multi-select
 * facet is bound to an array filter key; each value's live count comes from the
 * /assets/stats aggregate response (see AssetStatsData). Boolean facets (owner
 * presence, internet reachability, control-plane) render as tri-state toggles.
 */

import type { AssetStatsData } from '../hooks/use-assets'
import {
  ATTRIBUTION_FILTER_VALUES,
  DISCOVERED_BY_VALUES,
  SCOPE_STATUS_VALUES,
  countActiveFilters,
  type InventoryFilters,
} from './inventory-url'
import { ASSET_SCOPE_LABELS, EXPOSURE_LEVEL_LABELS } from '../types/asset.types'
import { MONITORING_STATES, MONITORING_STATE_FALLBACK } from './monitoring-state'
import { ASSET_CRITICALITY_LEVELS, CRITICALITY_LABELS } from '@/lib/criticality'

/** Data classification levels (mirrors the api CHECK constraint on assets). */
export const DATA_CLASSIFICATION_LABELS: Record<string, string> = {
  public: 'Public',
  internal: 'Internal',
  confidential: 'Confidential',
  restricted: 'Restricted',
  secret: 'Secret',
}

/** Attribution filter labels (RFC-036; the asset page uses the same words). */
export const ATTRIBUTION_FILTER_LABELS: Record<string, string> = {
  confirmed: 'Confirmed',
  unknown: 'No record (added before EASM)',
  discovered: 'Discovered',
  needs_review: 'Needs review',
  candidate: 'Candidate',
  dependency: 'Dependency',
  monitor_only: 'Watch only',
  rejected: 'Not ours',
  provider_address: 'Provider addresses',
}

/** Deployment environments (mirrors the api CHECK constraint on assets). */
export const ENVIRONMENT_LABELS: Record<string, string> = {
  production: 'Production',
  staging: 'Staging',
  development: 'Development',
  testing: 'Testing',
  dr: 'Disaster Recovery',
}

export const STATUS_LABELS: Record<string, string> = {
  active: 'Active',
  inactive: 'Inactive',
  archived: 'Archived',
}

/**
 * How a facet sources the *set* of values it offers:
 *  - 'static': a fixed ordered list (enum-like) — always shown, count may be 0.
 *  - 'dynamic': keys discovered from the stats count map (type, provider, BU).
 */
export type FacetValueSource = 'static' | 'dynamic'

export interface MultiFacetDef {
  kind: 'multi'
  /** InventoryFilters key holding the selected values (an array field). */
  filterKey: Extract<
    keyof InventoryFilters,
    | 'types'
    | 'criticalities'
    | 'statuses'
    | 'scopes'
    | 'exposures'
    | 'dataClassifications'
    | 'environments'
    | 'providers'
    | 'businessUnitIds'
    | 'attribution'
    | 'scopeStatus'
    | 'monitoringState'
    | 'liveness'
    | 'discoveredBy'
  >
  label: string
  source: FacetValueSource
  /** Static ordered value list (source==='static'). */
  values?: string[]
  /** Human label for a value; falls back to the raw value. */
  labelFor?: (value: string) => string
  /** Live per-value count map from stats. */
  counts: (stats: AssetStatsData) => Record<string, number>
  /** Show a search box within the facet (long lists: BU, provider, tags). */
  searchable?: boolean
}

export interface BoolFacetDef {
  kind: 'bool'
  filterKey: Extract<keyof InventoryFilters, 'hasOwner' | 'isControlPlane' | 'isInternetFacing'>
  label: string
  /** Label + count for the true / false options. */
  trueLabel: string
  falseLabel: string
  counts: (stats: AssetStatsData) => Record<string, number> // keys "true"|"false"
}

export type FacetDef = MultiFacetDef | BoolFacetDef

export interface FacetGroup {
  id: string
  label: string
  facets: FacetDef[]
}

const identity = (v: string) => v

/** Liveness states offered by the inventory filter (asset liveness). */
const LIVENESS_FACET_VALUES = ['unreachable', 'unresolvable', 'gone', 'alive', 'unknown'] as const
const LIVENESS_FACET_FALLBACK: Record<string, string> = {
  unreachable: 'Unreachable',
  unresolvable: 'Unresolvable',
  gone: 'Gone',
  alive: 'Alive',
  unknown: 'Not checked',
}

/**
 * Build the facet groups. `businessUnitLabels` maps a BU id -> name (fetched
 * separately) so the Business-unit facet shows names, not UUIDs.
 */
/** A translator as `useTranslation()` returns it. */
export type FacetT = (key: string, fallback?: string) => string

const englishT: FacetT = (_key, fallback) => fallback ?? ''

/**
 * The scoping facets (RFC-054 §15): scope status and what discovered the
 * asset. Labels go through the translator.
 */
export function scopingFacetGroup(t: FacetT = englishT): FacetGroup {
  return {
    id: 'scoping',
    label: t('assets.triage.facets.group', 'Scope'),
    facets: [
      {
        kind: 'multi',
        filterKey: 'scopeStatus',
        label: t('assets.triage.facets.scopeStatus', 'Scope status'),
        source: 'static',
        values: [...SCOPE_STATUS_VALUES],
        labelFor: (v) => t(`assets.triage.scopeStatus.${v}`, SCOPE_STATUS_FALLBACK[v] ?? v),
        // The stats endpoint has no scope status breakdown.
        counts: () => ({}),
      },
      {
        kind: 'multi',
        filterKey: 'monitoringState',
        label: t('assets.monitoring.facet', 'Monitoring'),
        source: 'static',
        values: [...MONITORING_STATES],
        labelFor: (v) =>
          t(
            `assets.monitoring.state.${v}`,
            MONITORING_STATE_FALLBACK[v as keyof typeof MONITORING_STATE_FALLBACK] ?? v
          ),
        counts: () => ({}),
      },
      {
        kind: 'multi',
        filterKey: 'liveness',
        label: t('assetLiveness.filter.label', 'Liveness'),
        source: 'static',
        values: [...LIVENESS_FACET_VALUES],
        labelFor: (v) => t(`assetLiveness.state.${v}`, LIVENESS_FACET_FALLBACK[v] ?? v),
        // The stats endpoint has no liveness breakdown.
        counts: () => ({}),
      },
      {
        kind: 'multi',
        filterKey: 'discoveredBy',
        label: t('assets.triage.facets.discoveredBy', 'Found by'),
        source: 'static',
        values: [...DISCOVERED_BY_VALUES],
        labelFor: (v) => t(`assets.triage.discoveredBy.${v}`, DISCOVERED_BY_FALLBACK[v] ?? v),
        counts: () => ({}),
      },
    ],
  }
}

const SCOPE_STATUS_FALLBACK: Record<string, string> = {
  in_scope: 'In scope',
  not_covered: 'Not in scope (passive only)',
  excluded: 'Out of scope',
  internal: 'Internal',
}

const DISCOVERED_BY_FALLBACK: Record<string, string> = {
  fqdn_under_verified_root: 'Certificate logs, verified domain',
  fqdn_under_asserted_root: 'Certificate logs, listed domain',
  tenant_scanned: 'A scan target',
  tenant_scan_discovered: 'Found by a scan',
  matches_scope_target: 'Under a scope entry',
  certificate_san: 'Named in a TLS certificate',
}

/** The asset types the Type facet offers (the open lens's, or all) with labels and counts. */
export interface TypeFacetOptions {
  labels: Record<string, string>
  counts: Record<string, number>
}

export function buildFacetGroups(
  businessUnitLabels: Record<string, string>,
  t: FacetT = englishT,
  typeOptions?: TypeFacetOptions
): FacetGroup[] {
  // A value's label: its translation, else the English constant, else the raw value.
  const valueLabel =
    (key: string, labels: Record<string, string>) =>
    (v: string): string =>
      t(`assets.facets.value.${key}.${v}`, labels[v] ?? v)
  return [
    scopingFacetGroup(t),
    {
      id: 'kind',
      label: t('assets.facets.group.kind', 'Kind'),
      facets: [
        ...(typeOptions
          ? [
              {
                kind: 'multi',
                filterKey: 'types',
                label: t('assets.facets.type', 'Type'),
                source: 'static',
                // Most assets first; a type picked by hand that the counts do
                // not list (none in scope) is added by the panel itself.
                values: Object.keys(typeOptions.labels).sort(
                  (a, b) => (typeOptions.counts[b] ?? 0) - (typeOptions.counts[a] ?? 0)
                ),
                labelFor: (v: string) => typeOptions.labels[v] ?? v,
                counts: () => typeOptions.counts,
              } satisfies MultiFacetDef,
            ]
          : []),
        {
          kind: 'multi',
          filterKey: 'criticalities',
          label: t('assets.facets.criticalities', 'Criticality'),
          source: 'static',
          values: [...ASSET_CRITICALITY_LEVELS],
          labelFor: valueLabel('criticalities', CRITICALITY_LABELS),
          counts: (s) => s.byCriticality,
        },
      ],
    },
    {
      id: 'business',
      label: t('assets.facets.group.business', 'Business'),
      facets: [
        {
          kind: 'multi',
          filterKey: 'businessUnitIds',
          label: t('assets.facets.businessUnitIds', 'Business unit'),
          source: 'dynamic',
          labelFor: (v) => businessUnitLabels[v] ?? v,
          counts: (s) => s.byBusinessUnit,
          searchable: true,
        },
        {
          kind: 'bool',
          filterKey: 'hasOwner',
          label: t('assets.facets.hasOwner', 'Ownership'),
          trueLabel: t('assets.facets.hasOwnerTrue', 'Has owner'),
          falseLabel: t('assets.facets.hasOwnerFalse', 'Unowned'),
          counts: (s) => s.byHasOwner,
        },
        {
          kind: 'multi',
          filterKey: 'attribution',
          label: t('assets.facets.attribution', 'Attribution'),
          source: 'static',
          values: [...ATTRIBUTION_FILTER_VALUES],
          labelFor: valueLabel('attribution', ATTRIBUTION_FILTER_LABELS),
          // The stats endpoint has no attribution breakdown.
          counts: () => ({}),
        },
        {
          kind: 'multi',
          filterKey: 'dataClassifications',
          label: t('assets.facets.dataClassifications', 'Data classification'),
          source: 'static',
          values: ['public', 'internal', 'confidential', 'restricted', 'secret'],
          labelFor: valueLabel('dataClassifications', DATA_CLASSIFICATION_LABELS),
          counts: (s) => s.byDataClassification,
        },
      ],
    },
    {
      id: 'exposure',
      label: t('assets.facets.group.exposure', 'Exposure'),
      facets: [
        {
          kind: 'multi',
          filterKey: 'exposures',
          label: t('assets.facets.exposures', 'Exposure level'),
          source: 'static',
          values: ['public', 'restricted', 'private', 'isolated', 'unknown'],
          labelFor: valueLabel('exposures', EXPOSURE_LEVEL_LABELS),
          counts: (s) => s.byExposure,
        },
        {
          kind: 'bool',
          filterKey: 'isInternetFacing',
          label: t('assets.facets.isInternetFacing', 'Internet-facing'),
          trueLabel: t('assets.facets.isInternetFacingTrue', 'Internet-facing'),
          falseLabel: t('assets.facets.isInternetFacingFalse', 'Not internet-facing'),
          counts: (s) => s.byInternetFacing,
        },
        {
          kind: 'bool',
          filterKey: 'isControlPlane',
          label: t('assets.facets.isControlPlane', 'Control plane'),
          trueLabel: t('assets.facets.isControlPlaneTrue', 'Control plane'),
          falseLabel: t('assets.facets.isControlPlaneFalse', 'Not a control plane'),
          counts: (s) => s.byControlPlane,
        },
        {
          kind: 'multi',
          filterKey: 'scopes',
          label: t('assets.facets.scopes', 'Scope'),
          source: 'static',
          values: ['internal', 'external', 'cloud', 'partner', 'vendor', 'shadow'],
          labelFor: valueLabel('scopes', ASSET_SCOPE_LABELS),
          counts: (s) => s.byScope,
        },
      ],
    },
    {
      id: 'lifecycle',
      label: t('assets.facets.group.lifecycle', 'Lifecycle'),
      facets: [
        {
          kind: 'multi',
          filterKey: 'statuses',
          label: t('assets.facets.statuses', 'Status'),
          source: 'static',
          values: ['active', 'inactive', 'archived'],
          labelFor: valueLabel('statuses', STATUS_LABELS),
          counts: (s) => s.byStatus,
        },
        {
          kind: 'multi',
          filterKey: 'environments',
          label: t('assets.facets.environments', 'Environment'),
          source: 'static',
          values: ['production', 'staging', 'development', 'testing', 'dr'],
          labelFor: valueLabel('environments', ENVIRONMENT_LABELS),
          counts: (s) => s.byEnvironment,
        },
        {
          kind: 'multi',
          filterKey: 'providers',
          label: t('assets.facets.providers', 'Provider or source'),
          source: 'dynamic',
          labelFor: identity,
          counts: (s) => s.byProvider,
          searchable: true,
        },
      ],
    },
  ]
}

/** A one-click preset: a partial filter patch + a predicate for "is it active". */
export interface QuickPreset {
  id: string
  label: string
  /** i18n key of the label (the label is the English fallback). */
  labelKey?: string
  /** The filter values this preset sets when activated. */
  apply: Partial<InventoryFilters>
  /** Active when every key in `apply` matches the current filters. */
  isActive: (f: InventoryFilters) => boolean
}

/** now - 30 days as an ISO instant (recomputed per call so it stays fresh). */
export function staleBeforeISO(days = 30): string {
  return new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString()
}

export const QUICK_PRESETS: QuickPreset[] = [
  {
    id: 'crown-jewels',
    labelKey: 'assets.views.crownJewels',
    label: 'Crown jewels',
    apply: { isCrownJewel: true },
    isActive: (f) => f.isCrownJewel === true,
  },
  {
    id: 'internet-facing',
    labelKey: 'assets.views.internetFacing',
    label: 'Internet-facing',
    apply: { isInternetFacing: true },
    isActive: (f) => f.isInternetFacing === true,
  },
  {
    id: 'critical-with-findings',
    labelKey: 'assets.views.criticalWithFindings',
    label: 'Critical + has findings',
    apply: { criticalities: ['critical'], hasFindings: true },
    isActive: (f) => f.criticalities?.includes('critical') === true && f.hasFindings === true,
  },
  {
    id: 'unowned',
    labelKey: 'assets.views.unowned',
    label: 'Unowned',
    apply: { hasOwner: false },
    isActive: (f) => f.hasOwner === false,
  },
  {
    // The signed-in person's own assets (primary or secondary owner by name).
    // It stores only owned_by=me, so a saved or shared view means whoever
    // opens it.
    id: 'mine',
    labelKey: 'assets.views.mine',
    label: 'Mine',
    apply: { ownedBy: 'me' },
    isActive: (f) => f.ownedBy === 'me',
  },
  {
    id: 'control-planes',
    labelKey: 'assets.views.controlPlanes',
    label: 'Control planes',
    apply: { isControlPlane: true },
    isActive: (f) => f.isControlPlane === true,
  },
  {
    id: 'bug-bounty',
    labelKey: 'assets.views.bugBounty',
    label: 'Bug bounty',
    apply: { programAssets: 'only' },
    isActive: (f) => f.programAssets === 'only',
  },
  {
    id: 'stale',
    labelKey: 'assets.views.stale',
    label: 'Stale >30d',
    apply: { lastSeenBefore: staleBeforeISO(30) },
    isActive: (f) => !!f.lastSeenBefore,
  },
]

const DAY_MS = 24 * 60 * 60 * 1000

/**
 * The triage views (research/124): what discovery added that no entry
 * covers, what is out of scope, and what arrived since the viewer's last
 * visit (`lastVisitISO`; without one, the last 7 days).
 */
export function triagePresets(lastVisitISO?: string, now = Date.now()): QuickPreset[] {
  const since = lastVisitISO ?? new Date(now - 7 * DAY_MS).toISOString()
  return [
    {
      id: 'not-in-scope',
      label: 'Not in scope (passive only)',
      labelKey: 'assets.views.notInScope',
      apply: { scopeStatus: ['not_covered'] },
      isActive: (f) => f.scopeStatus?.includes('not_covered') === true,
    },
    {
      id: 'discovered',
      label: 'Discovered',
      labelKey: 'assets.views.discovered',
      apply: { attribution: ['discovered'] },
      isActive: (f) => f.attribution?.includes('discovered') === true,
    },
    {
      id: 'out-of-scope',
      label: 'Out of scope',
      labelKey: 'assets.views.outOfScope',
      // Names marked not ours are outside the default inventory: show all.
      apply: { scopeStatus: ['excluded'], attribution: ['all'] },
      isActive: (f) => f.scopeStatus?.includes('excluded') === true,
    },
    {
      id: 'new-since-visit',
      label: 'New since last visit',
      labelKey: 'assets.views.newSinceVisit',
      apply: { firstSeenAfter: since },
      isActive: (f) => !!f.firstSeenAfter,
    },
  ]
}

/**
 * The expiry views (properties of format expiry: a certificate's not_after, a
 * domain's expires_at). The instants are taken when the views are built, so
 * build them when the menu renders. "Expired" also clears a lower bound left
 * by the other view, so switching between them never yields an empty range.
 */
export function expiryPresets(now = Date.now()): QuickPreset[] {
  const nowISO = new Date(now).toISOString()
  return [
    {
      id: 'expired',
      labelKey: 'assets.views.expired',
      label: 'Expired',
      apply: { expiresBefore: nowISO, expiresAfter: undefined },
      isActive: (f) => !!f.expiresBefore && !f.expiresAfter,
    },
    {
      id: 'expiring-30d',
      labelKey: 'assets.views.expiring30d',
      label: 'Expiring in 30 days',
      apply: { expiresAfter: nowISO, expiresBefore: new Date(now + 30 * DAY_MS).toISOString() },
      isActive: (f) => !!f.expiresBefore && !!f.expiresAfter,
    },
  ]
}

/**
 * Compute the filters after toggling a preset OFF, removing only the values the
 * preset itself contributed and preserving anything the user selected manually.
 *
 * For an array-valued key (e.g. `criticalities`) this subtracts the preset's own
 * values and keeps the remainder — so a user who added `high`/`medium` on top of
 * the "Critical + has findings" preset keeps them when the preset is switched
 * off. The key is dropped only when nothing remains. Scalar keys (booleans,
 * timestamps) are fully owned by the preset, so they are removed outright.
 */
export function deactivatePreset(filters: InventoryFilters, preset: QuickPreset): InventoryFilters {
  const next: InventoryFilters = { ...filters }
  for (const key of Object.keys(preset.apply) as (keyof InventoryFilters)[]) {
    const presetVal = preset.apply[key]
    const currentVal = next[key]
    if (key === 'extra') {
      // Filters the page has no control for: take out this view's own entries.
      const extra = { ...(filters.extra ?? {}) }
      for (const k of Object.keys((presetVal as Record<string, string>) ?? {})) delete extra[k]
      if (Object.keys(extra).length > 0) next.extra = extra
      else delete next.extra
    } else if (Array.isArray(presetVal) && Array.isArray(currentVal)) {
      const removed = new Set<string>(presetVal as string[])
      const remaining = (currentVal as string[]).filter((v) => !removed.has(v))
      if (remaining.length > 0) {
        ;(next as Record<string, unknown>)[key] = remaining
      } else {
        delete next[key]
      }
    } else {
      delete next[key]
    }
  }
  return next
}

/**
 * The starter view the list shows, when the filters are exactly one starter
 * view's and nothing else that filters (sort, page, page size and the open
 * tab are not filters). The list's title then reads that view's name, with no
 * "Modified" (server/docs/specs/starter-view-title.md).
 */
export function exactStarterView(
  filters: InventoryFilters,
  presets: readonly QuickPreset[]
): QuickPreset | undefined {
  const on = presets.filter(
    (p) => p.isActive(filters) && countActiveFilters(deactivatePreset(filters, p)) === 0
  )
  return on.length === 1 ? on[0] : undefined
}

/**
 * The starter views of a type tab (the External surface lens): a few filters
 * people reach for on that type, on top of the common quick views. Instants are
 * taken when the views are built, so build them when the menu renders.
 */
export function tabPresets(tabId: string | undefined, now = Date.now()): QuickPreset[] {
  const weekAgo = new Date(now - 7 * DAY_MS).toISOString()
  switch (tabId) {
    case 'domain':
      return [
        {
          id: 'root-domains',
          labelKey: 'assets.views.rootDomains',
          label: 'Root domains',
          apply: { isPrimary: true },
          isActive: (f) => f.isPrimary === true,
        },
      ]
    case 'subdomain':
      return [
        {
          id: 'not-resolving',
          labelKey: 'assets.views.notResolving',
          label: 'Not resolving',
          apply: { resolution: 'not_resolving' },
          isActive: (f) => f.resolution === 'not_resolving',
        },
        {
          id: 'new-this-week',
          labelKey: 'assets.views.newThisWeek',
          label: 'New this week',
          apply: { firstSeenAfter: weekAgo },
          isActive: (f) => !!f.firstSeenAfter,
        },
      ]
    case 'ip_address':
      return [
        {
          id: 'public-addresses',
          labelKey: 'assets.views.publicAddresses',
          label: 'Public addresses',
          apply: { exposures: ['public'] },
          isActive: (f) => f.exposures?.includes('public') === true,
        },
        {
          id: 'with-open-ports',
          labelKey: 'assets.views.withOpenPorts',
          label: 'With open ports',
          apply: { extra: { port_gte: '1' } },
          isActive: (f) => f.extra?.port_gte === '1',
        },
        {
          id: 'seen-7d',
          labelKey: 'assets.views.seenLast7Days',
          label: 'Seen in the last 7 days',
          apply: { lastSeenAfter: weekAgo },
          isActive: (f) => !!f.lastSeenAfter,
        },
      ]
    default:
      return []
  }
}

/** The filters after turning a preset on: its values on top, its extra entries merged into the viewer's. */
export function applyPreset(filters: InventoryFilters, preset: QuickPreset): InventoryFilters {
  const next: InventoryFilters = { ...filters, ...preset.apply, page: 1 }
  if (preset.apply.extra) next.extra = { ...(filters.extra ?? {}), ...preset.apply.extra }
  return next
}
