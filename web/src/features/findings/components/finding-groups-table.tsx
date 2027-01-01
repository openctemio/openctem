'use client'

/**
 * Grouped findings: one findings table, a header row per group (from the
 * groups API, with its counts) and the group's findings under it, loaded when
 * the group expands. The house pattern for grouped lists: see "Grouped lists"
 * in docs/ui-style-contract.md.
 */

import { useTranslation } from '@/context/i18n-provider'
import * as React from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { Button } from '@/components/ui/button'
import {
  DataTable,
  ErrorState,
  SeverityBadge,
  type DataTableBulk,
  type DataTableRowGroups,
  type DataTableSelectMode,
  type MobileRowSelection,
} from '@/features/shared'
import { formatEpssScore } from '@/lib/epss'
import { KevBadge } from '@/components/ui/kev-badge'
import { cn } from '@/lib/utils'
import { maskSensitiveText } from '@/lib/mask-sensitive'
import { useLazyGroupRows } from '@/hooks/use-lazy-group-rows'
import type { FilterPanelToggleProps } from '@/features/shared/components/filter-button'
import type { DataTableSearch } from '@/features/shared'
import {
  useFindingGroups,
  type FindingGroup,
  type FindingGroupStats,
  type GroupByDimension,
} from '../api/use-finding-groups'
import { buildFindingsEndpoint, fetchFindings } from '../api/use-findings-api'
import type { ApiFinding, FindingApiFilters } from '../api/finding-api.types'
import { withoutPaging } from '../lib/list-query'
import {
  FINDINGS_FIXED_STATUSES,
  FINDINGS_OPEN_STATUSES,
} from '@/features/findings/lib/list-defaults'
import { formatPercent } from '@/lib/format-metric'

/** The dimensions the Findings page groups by (the groups API's group_by). */
export const GROUP_BY_DIMENSIONS: GroupByDimension[] = [
  'cve_id',
  'rule_id',
  'asset_id',
  'owner_id',
  'severity',
  'source',
  'component_id',
  'finding_type',
  'family',
]

/** Statuses the grouped view counts when no status filter is set: open and fixed. */
export const GROUPED_DEFAULT_STATUSES = [
  ...FINDINGS_OPEN_STATUSES,
  ...FINDINGS_FIXED_STATUSES,
].join(',')
/** Rows a group shows when it opens, and how many "Show more" adds. */
const FIRST_ROWS = 5
const MORE_ROWS = 20
/** Groups open on arrival; the rest load when opened (each costs a request). */
const OPEN_ON_ARRIVAL = 3

const EMPTY_STATS: FindingGroupStats = {
  total: 0,
  open: 0,
  in_progress: 0,
  fix_applied: 0,
  resolved: 0,
  affected_assets: 0,
  resolved_assets: 0,
  progress_pct: 0,
}

/**
 * The list filter that selects one group's findings, or null when the list
 * API cannot express the dimension (the group is then a header only).
 */
export function groupRowFilter(
  dimension: GroupByDimension,
  key: string
): Partial<FindingApiFilters> | null {
  switch (dimension) {
    case 'asset_id':
      return { asset_id: key }
    case 'severity':
      return { severities: [key as NonNullable<FindingApiFilters['severities']>[number]] }
    case 'source':
      return { sources: [key as NonNullable<FindingApiFilters['sources']>[number]] }
    case 'component_id':
      return { component_id: key }
    case 'cve_id':
      return { cve_ids: [key] }
    case 'rule_id':
      return { rule_id: key }
    case 'finding_type':
      return { finding_types: [key] }
    case 'family':
      return { families: [key] }
    default:
      return null
  }
}

/**
 * Whether a returned finding belongs to the group. An API that does not know
 * a filter ignores it and returns other findings; those must not be shown
 * under the group's header.
 */
function belongsToGroup(dimension: GroupByDimension, key: string, f: ApiFinding): boolean {
  switch (dimension) {
    case 'cve_id':
      return f.cve_id === key
    case 'rule_id':
      return f.rule_id === key
    case 'finding_type':
      return (f.finding_type ?? '') === key
    case 'family':
      return (f.family ?? '') === key
    case 'asset_id':
      return f.asset_id === key
    default:
      return true
  }
}

class GroupFilterUnsupported extends Error {}

const humanize = (v: string) => v.charAt(0).toUpperCase() + v.slice(1).replace(/_/g, ' ')

/**
 * A group's name as a header may show it. A rule, asset, component, type,
 * family or CVE label is text a scanner or an importer wrote, so it is masked
 * like a row's title. An owner group is named after a member of the
 * organization (an identity, not scanner text) and stays as it is.
 */
export function groupDisplayLabel(group: Pick<FindingGroup, 'group_type' | 'label'>): string {
  return group.group_type === 'owner' ? group.label : maskSensitiveText(group.label)
}

/** Group name plus the facts that identify it (type, owner, CVSS / EPSS, KEV). */
function GroupTitle({ group }: { group: FindingGroup }) {
  const { t } = useTranslation()
  const stats = group.stats ?? EMPTY_STATS
  const meta = group.metadata ?? {}
  const facts: string[] = []
  if (group.group_type === 'cve') {
    if (meta.cvss_score) facts.push(`CVSS ${String(meta.cvss_score)}`)
    if (meta.epss_score) facts.push(`EPSS ${formatEpssScore(Number(meta.epss_score))}`)
  }
  if (group.group_type === 'asset') {
    if (meta.asset_type) facts.push(humanize(String(meta.asset_type)))
    // The owner is a member's name: an identity, not scanner text.
    if (meta.owner)
      facts.push(t('findings.groupsTable.owner', 'Owner {name}', { name: String(meta.owner) }))
  }
  if (group.group_type === 'component' && meta.ecosystem) facts.push(String(meta.ecosystem))
  if (group.group_type === 'rule') {
    // The rule id is the key; the label is the rule name or a title.
    if (group.label !== group.group_key) facts.push(maskSensitiveText(group.group_key))
    if (Array.isArray(meta.tools) && meta.tools.length > 0) facts.push(meta.tools.join(', '))
  }
  facts.push(
    stats.total === 1
      ? t('findings.groupsTable.findingOne', '{count} finding', { count: stats.total })
      : t('findings.groupsTable.findingMany', '{count} findings', { count: stats.total })
  )
  if (group.group_type !== 'asset') {
    facts.push(
      stats.affected_assets === 1
        ? t('findings.groupsTable.assetOne', '{count} asset', { count: stats.affected_assets })
        : t('findings.groupsTable.assetMany', '{count} assets', { count: stats.affected_assets })
    )
  }

  const isSeverityGroup = group.group_type === 'severity'
  const label = groupDisplayLabel(group)
  return (
    <span className="flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-1">
      {isSeverityGroup ? (
        <SeverityBadge
          severity={group.group_key as 'critical' | 'high' | 'medium' | 'low' | 'info'}
        />
      ) : (
        <span
          className={cn(
            'max-w-[28rem] truncate text-sm font-medium text-foreground',
            group.group_type === 'cve' && /^CVE-/i.test(group.label) && 'font-mono'
          )}
          title={label}
        >
          {group.group_type === 'finding_type' ? humanize(label) : label}
        </span>
      )}
      {group.group_type === 'cve' && group.severity && (
        <SeverityBadge
          severity={group.severity as 'critical' | 'high' | 'medium' | 'low' | 'info'}
        />
      )}
      {Boolean(meta.cisa_kev) && <KevBadge />}
      <span className="tabular-nums">{facts.join(', ')}</span>
    </span>
  )
}

/**
 * Status mix and verified share, the group header's summary slot. The counts
 * and the progress each stay on one line, and the progress moves under the
 * counts when the header is narrow. A status is coloured only when it has
 * findings.
 */
export function GroupStatusSummary({ stats }: { stats: FindingGroupStats }) {
  const { t } = useTranslation()
  const parts: { label: string; value: number; dot: string }[] = [
    { label: t('findings.groupsTable.open', 'open'), value: stats.open, dot: 'bg-destructive' },
    {
      label: t('findings.groupsTable.fixing', 'fixing'),
      value: stats.in_progress,
      dot: 'bg-info',
    },
    {
      label: t('findings.groupsTable.applied', 'applied'),
      value: stats.fix_applied,
      dot: 'bg-warning',
    },
    {
      label: t('findings.groupsTable.resolved', 'resolved'),
      value: stats.resolved,
      dot: 'bg-success',
    },
  ]
  const pct = Math.max(0, Math.min(100, stats.progress_pct))
  return (
    <span
      data-slot="group-status-summary"
      className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 tabular-nums"
    >
      <span className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
        {parts.map((p) => (
          <span key={p.label} className="flex items-center gap-1 whitespace-nowrap">
            <span
              aria-hidden
              className={cn(
                'size-1.5 rounded-full',
                p.value > 0 ? p.dot : 'bg-muted-foreground/30'
              )}
            />
            <span className={cn(p.value > 0 && 'text-foreground')}>{p.value}</span> {p.label}
          </span>
        ))}
      </span>
      <span
        className="flex items-center gap-1.5 whitespace-nowrap"
        title={t('findings.groupsTable.resolvedVerified', 'Resolved and verified')}
      >
        <span
          className="h-1.5 w-14 overflow-hidden rounded-full bg-muted-foreground/15"
          role="progressbar"
          aria-valuenow={Math.round(pct)}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-label={t('findings.groupsTable.verifiedLabel', 'Verified')}
        >
          <span className="block h-full rounded-full bg-success" style={{ width: `${pct}%` }} />
        </span>
        {t('findings.groupsTable.verifiedPct', '{pct} verified', { pct: formatPercent(pct) })}
      </span>
    </span>
  )
}

export interface FindingGroupsTableProps<TRow extends { id: string }> {
  dimension: GroupByDimension
  /** The page's facet filters the groups API understands. */
  filters?: {
    severities?: string
    statuses?: string
    sources?: string
    assignedToMe?: boolean
    /** Only findings seen on a feature branch alone. */
    branchOnly?: boolean
    view?: string
    /** The state lens; when set, it is the status scope (no default statuses). */
    state?: 'open' | 'fixed' | 'dispositioned' | 'all'
  }
  /**
   * The ungrouped list's filter. When set, groups and their rows run exactly
   * this filter (so search, priority, KEV, SLA and context filters apply), and
   * `filters` is ignored.
   */
  query?: FindingApiFilters
  /** Status scope for groups and rows; defaults to the facet statuses, else the lens, else open-to-resolved. */
  statuses?: string
  columns: ColumnDef<TRow>[]
  /** API finding → table row (the page's transform). */
  toRow: (f: ApiFinding) => TRow
  /** Groups page, 0-based, and size (the page keeps them in the URL). */
  pagination: { pageIndex: number; pageSize: number }
  onPaginationChange: (p: { pageIndex: number; pageSize: number }) => void
  pageSizeOptions?: number[]
  /** Group actions in the header (View, Mark fixed, Approve...). */
  renderGroupActions?: (group: FindingGroup) => React.ReactNode
  /** Opens the group in the full list; also offered when a group has more rows than load here. */
  onViewGroup?: (group: FindingGroup) => void
  onRowClick?: (row: TRow) => void
  onSelectionChange?: (rows: TRow[]) => void
  /** Several rows at once: the table's checkbox column and bulk bar. */
  bulk?: DataTableBulk<TRow>
  /** Phone select mode held by the page (its More offers "Select"). */
  selectMode?: DataTableSelectMode
  resetSelectionKey?: string | number
  mobileRow?: (row: TRow, selection: MobileRowSelection) => React.ReactNode
  filterToggle?: FilterPanelToggleProps
  /** The list's server search (the toolbar draws it, joined to the filter trigger). */
  search?: DataTableSearch
  toolbarStart?: React.ReactNode
  toolbarEnd?: React.ReactNode
  /** A full-width row under the toolbar (the active context-filter chips). */
  toolbarBelow?: React.ReactNode
  /** Page content between the toolbar and the rows (`DataTable` `beforeRows`). */
  beforeRows?: React.ReactNode
  /** Bump to reload groups and their rows after a change. */
  reloadKey?: number
  /** Called with the groups on screen (e.g. to decide on page-level actions). */
  onGroupsLoaded?: (groups: FindingGroup[]) => void
  emptyMessage?: string
  emptyDescription?: string
}

export function FindingGroupsTable<TRow extends { id: string }>({
  dimension,
  filters,
  query: queryProp,
  statuses: statusesProp,
  columns,
  toRow,
  pagination,
  onPaginationChange,
  pageSizeOptions,
  renderGroupActions,
  onViewGroup,
  onRowClick,
  onSelectionChange,
  bulk,
  selectMode,
  resetSelectionKey,
  mobileRow,
  filterToggle,
  search,
  toolbarStart,
  toolbarEnd,
  toolbarBelow,
  beforeRows,
  reloadKey = 0,
  onGroupsLoaded,
  emptyMessage,
  emptyDescription,
}: FindingGroupsTableProps<TRow>) {
  const { t } = useTranslation()
  const lens = statusesProp ? undefined : filters?.state
  const statuses = statusesProp || filters?.statuses || (lens ? '' : GROUPED_DEFAULT_STATUSES)
  const severities = filters?.severities
  const sources = filters?.sources
  const assignedToMe = !!filters?.assignedToMe
  const branchOnly = !!filters?.branchOnly
  const savedView = filters?.view
  // The list filter without paging; a fixed status scope (the verification
  // queue) overrides its status and lens.
  const query = React.useMemo(() => {
    if (!queryProp) return undefined
    const q = withoutPaging(queryProp)
    if (!statusesProp) return q
    const scoped: FindingApiFilters = {
      ...q,
      statuses: statusesProp.split(',') as NonNullable<FindingApiFilters['statuses']>,
    }
    delete scoped.state
    delete scoped.exclude_statuses
    return scoped
  }, [queryProp, statusesProp])
  const queryKey = query ? JSON.stringify(query) : ''
  const {
    data,
    error,
    isLoading,
    mutate: mutateGroups,
  } = useFindingGroups({
    query,
    group_by: dimension,
    statuses: statuses || undefined,
    state: lens,
    severities: filters?.severities || undefined,
    sources: filters?.sources || undefined,
    assigned_to_me: !!filters?.assignedToMe,
    branch_only: branchOnly,
    view: filters?.view,
    page: pagination.pageIndex + 1,
    per_page: pagination.pageSize,
  })
  const groups = React.useMemo(() => data?.data ?? [], [data])
  const groupKeys = React.useMemo(() => groups.map((g) => g.group_key), [groups])
  const byKey = React.useMemo(() => new Map(groups.map((g) => [g.group_key, g])), [groups])
  const expandable = groupRowFilter(dimension, '') !== null

  const onGroupsLoadedRef = React.useRef(onGroupsLoaded)
  React.useEffect(() => {
    onGroupsLoadedRef.current = onGroupsLoaded
  })
  React.useEffect(() => {
    onGroupsLoadedRef.current?.(groups)
  }, [groups])

  // Which groups are open: the first few of each new set of groups.
  const scope = [
    dimension,
    statuses,
    lens ?? '',
    filters?.severities ?? '',
    filters?.sources ?? '',
    filters?.assignedToMe ? 'mine' : '',
    branchOnly ? 'branch-only' : '',
    savedView ?? '',
    queryKey,
    pagination.pageIndex,
    pagination.pageSize,
  ].join('|')
  const [expanded, setExpanded] = React.useState<{ scope: string; keys: string[] } | null>(null)
  const expandedKeys = React.useMemo(() => {
    if (!expandable) return []
    if (expanded?.scope === scope) return expanded.keys
    return groupKeys.slice(0, OPEN_ON_ARRIVAL)
  }, [expandable, expanded, scope, groupKeys])
  const setExpandedKeys = React.useCallback(
    (keys: string[]) => setExpanded({ scope, keys }),
    [scope]
  )

  const fetchGroup = React.useCallback(
    async (key: string, limit: number) => {
      const groupFilter = groupRowFilter(dimension, key)
      if (!groupFilter) return { rows: [] as ApiFinding[], total: 0 }
      const url = query
        ? buildFindingsEndpoint({ ...query, ...groupFilter, page: 1, per_page: limit })
        : buildFindingsEndpoint({
            ...(statuses && {
              statuses: statuses.split(',') as NonNullable<FindingApiFilters['statuses']>,
            }),
            ...(lens && { state: lens }),
            ...(severities && {
              severities: severities.split(',') as NonNullable<FindingApiFilters['severities']>,
            }),
            ...(sources && {
              sources: sources.split(',') as NonNullable<FindingApiFilters['sources']>,
            }),
            ...(assignedToMe && { assigned_to_me: true }),
            ...(branchOnly && { branch_only: true }),
            ...(savedView && { view: savedView }),
            ...groupFilter,
            page: 1,
            per_page: limit,
          })
      const res = await fetchFindings(url)
      const rows = res.data ?? []
      if (rows.some((f) => !belongsToGroup(dimension, key, f))) throw new GroupFilterUnsupported()
      return { rows, total: res.total ?? rows.length }
    },
    [dimension, query, statuses, lens, severities, sources, assignedToMe, branchOnly, savedView]
  )

  const lazy = useLazyGroupRows<ApiFinding>({
    keys: expandedKeys,
    fetchGroup,
    resetKey: scope,
    initialLimit: FIRST_ROWS,
  })

  // Reload groups and rows when the page reports a change.
  const lastReload = React.useRef(reloadKey)
  const { reload } = lazy
  React.useEffect(() => {
    if (lastReload.current === reloadKey) return
    lastReload.current = reloadKey
    void mutateGroups()
    reload()
  }, [reloadKey, mutateGroups, reload])

  // The loaded rows of the groups on this page, each tagged with its group.
  const { rows, keyOf } = React.useMemo(() => {
    const keyOf = new Map<string, string>()
    const rows: TRow[] = []
    for (const key of groupKeys) {
      for (const f of lazy.groups[key]?.rows ?? []) {
        if (keyOf.has(f.id)) continue
        keyOf.set(f.id, key)
        rows.push(toRow(f))
      }
    }
    return { rows, keyOf }
  }, [groupKeys, lazy.groups, toRow])

  const rowGroups = React.useMemo<DataTableRowGroups<TRow>>(
    () => ({
      groups: groupKeys,
      getKey: (r) => keyOf.get(r.id) ?? '',
      collapsible: expandable,
      selectable: true,
      expandedKeys,
      onExpandedKeysChange: setExpandedKeys,
      getLabel: (key) => {
        const g = byKey.get(key)
        return g ? groupDisplayLabel(g) || maskSensitiveText(key) : maskSensitiveText(key)
      },
      // An open group that has not answered yet shows skeleton rows.
      isGroupLoading: (key) => expandable && (!lazy.groups[key] || !!lazy.groups[key]?.loading),
      renderHeader: (key) => {
        const g = byKey.get(key)
        return g ? <GroupTitle group={g} /> : maskSensitiveText(key)
      },
      renderSummary: (key) => {
        const g = byKey.get(key)
        return g ? <GroupStatusSummary stats={g.stats ?? EMPTY_STATS} /> : null
      },
      renderActions: (key) => {
        const g = byKey.get(key)
        return g ? (renderGroupActions?.(g) ?? null) : null
      },
      renderFooter: (key, shown) => {
        const g = byKey.get(key)
        const st = lazy.groups[key]
        if (!g || !st) return null
        if (st.error instanceof GroupFilterUnsupported) {
          return (
            <span>
              {t('findings.groupsTable.opensInList', 'These findings open in the list.')}{' '}
              {onViewGroup && (
                <Button
                  variant="link"
                  size="sm"
                  className="h-auto p-0 text-xs"
                  onClick={() => onViewGroup(g)}
                >
                  {(g.stats?.total ?? 0) === 1
                    ? t('findings.groupsTable.viewOne', 'View the finding')
                    : t('findings.groupsTable.viewMany', 'View {count} findings', {
                        count: g.stats?.total ?? '',
                      })}
                </Button>
              )}
            </span>
          )
        }
        if (st.error) {
          return (
            <span className="text-destructive">
              {t('findings.groupsTable.loadFailed', 'Could not load these findings.')}{' '}
              <Button
                variant="link"
                size="sm"
                className="h-auto p-0 text-xs"
                onClick={() => lazy.retry(key)}
              >
                {t('common.retry', 'Retry')}
              </Button>
            </span>
          )
        }
        if (st.loading && shown.length === 0) return null
        if (st.total <= shown.length) return null
        const canLoadMore = lazy.limitOf(key) < lazy.maxLimit
        const more = Math.min(MORE_ROWS, st.total - shown.length)
        return (
          <span className="flex flex-wrap items-center gap-x-3 tabular-nums">
            <span>
              {t('findings.groupsTable.showing', 'Showing {shown} of {total}', {
                shown: shown.length,
                total: st.total,
              })}
            </span>
            {canLoadMore ? (
              <Button
                variant="link"
                size="sm"
                className="h-auto p-0 text-xs"
                disabled={st.loading}
                onClick={() => lazy.showMore(key, MORE_ROWS)}
              >
                {t('findings.groupsTable.showMore', 'Show {count} more', { count: more })}
              </Button>
            ) : (
              onViewGroup && (
                <Button
                  variant="link"
                  size="sm"
                  className="h-auto p-0 text-xs"
                  onClick={() => onViewGroup(g)}
                >
                  {t('findings.groupsTable.viewAll', 'View all {count} in the list', {
                    count: st.total,
                  })}
                </Button>
              )
            )}
          </span>
        )
      },
    }),
    [
      groupKeys,
      keyOf,
      expandable,
      expandedKeys,
      setExpandedKeys,
      byKey,
      lazy,
      renderGroupActions,
      onViewGroup,
      t,
    ]
  )

  if (error && !data) {
    return (
      <ErrorState
        title={t('findings.groupsTable.errorTitle', 'finding groups')}
        error={error}
        onRetry={() => mutateGroups()}
      />
    )
  }

  return (
    <DataTable
      columns={columns}
      data={rows}
      showSearch={false}
      filterToggle={filterToggle}
      search={search}
      toolbarStart={toolbarStart}
      toolbarEnd={toolbarEnd}
      toolbarBelow={toolbarBelow}
      beforeRows={beforeRows}
      getRowId={(r) => r.id}
      manualPagination
      rowCount={data?.pagination?.total ?? 0}
      pagination={pagination}
      onPaginationChange={onPaginationChange}
      pageSizeOptions={pageSizeOptions}
      paginationNoun={t('findings.groupsTable.groupsNoun', 'groups')}
      pageSizeLabel={t('findings.groupsTable.groupsPerPage', 'Groups per page')}
      isLoading={isLoading && !data}
      onRowClick={onRowClick}
      onSelectionChange={onSelectionChange}
      bulk={bulk}
      selectMode={selectMode}
      resetSelectionKey={resetSelectionKey}
      showSelectionCount={false}
      mobileRow={mobileRow}
      rowGroups={rowGroups}
      emptyMessage={emptyMessage ?? t('findings.groupsTable.empty', 'No findings to group')}
      emptyDescription={emptyDescription}
    />
  )
}
