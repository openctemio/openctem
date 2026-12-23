'use client'

/**
 * The emerging-threat triage queue: one row of tabs (does it affect us, can
 * we not tell, is it closed), a strip of counts that filter, one toolbar (state, search, filter panel, display), one compact row
 * per threat ranked by the exploitation-weighted score, and a drawer with the
 * why and the actions. Server text (products) is rendered as plain text.
 */

import { useCallback, useMemo, useState } from 'react'
import { useRouter } from 'next/navigation'
import type { ColumnDef } from '@tanstack/react-table'
import { CheckCheck, ExternalLink, PanelRight, RotateCcw, Siren, Wrench } from 'lucide-react'
import { toast } from 'sonner'
import { useTranslation } from '@/context/i18n-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import { Permission } from '@/lib/permissions'
import { formatDate } from '@/lib/app-locale'
import { Tabs, TabsContent, TabsCount, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { DataTable } from '@/features/shared/components/data-table'
import {
  DataTableRowActions,
  type RowAction,
} from '@/features/shared/components/data-table-row-actions'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import { EmptyState } from '@/features/shared/components/empty-state'
import { ErrorState } from '@/features/shared/components/error-state'
import {
  FacetOption,
  FacetPanel,
  FacetSection,
  FacetToggle,
} from '@/features/shared/components/facet-filter-panel'
import { FilterChipsRow } from '@/features/shared/components/filter-chips-row'
import {
  FilterPanelSlot,
  useFilterPanelOpen,
} from '@/features/shared/components/filter-panel-layout'
import { FilterSelect } from '@/features/shared/components/filter-select'
import { FilterSheet } from '@/features/shared/components/filter-sheet'
import { ListCount, ListTitleRow } from '@/features/shared/components/list-title-row'
import { MetricStrip, type MetricStripItem } from '@/features/shared/components/metric-strip'
import { RemovableFilterChip } from '@/features/shared/components/removable-filter-chip'
import { setAlertState, useEmergingThreats, useRevalidateEmergingThreats } from '../api'
import {
  LEVELS,
  THREAT_VIEWS,
  VIEW_STATES,
  type AlertLevel,
  type AlertState,
  type EmergingThreatSummary,
  type TargetState,
  type ThreatView,
} from '../types'
import {
  AffectedCell,
  CloseReason,
  ExploitBadges,
  LastChangeCell,
  LevelBadge,
  ScoreCell,
  StateBadge,
  ThreatCell,
} from './bits'
import { EmergingThreatSheet } from './emerging-threat-sheet'
import { useSearchQuery } from '@/hooks/use-search-query'
import { replaceUrlSearch, useUrlParams, useUrlSettled } from '@/hooks/use-url-param'
import { parseListQuery, writeListQuery, type ListQuery } from '../url-filters'

const PANEL_ID = 'emerging-threat-filters'
const detailHref = (id: string) => `/emerging-threats/${id}`

export function EmergingThreatsList() {
  const { t } = useTranslation()
  const router = useRouter()
  const revalidate = useRevalidateEmergingThreats()
  // Every filter lives in the URL (url-filters.ts), so a view can be linked
  // to: a dashboard level opens the list filtered to it.
  const params = useUrlParams()
  const urlSettled = useUrlSettled()
  const query = useMemo(() => parseListQuery(params), [params])
  const { view, level, state, internetOnly, kevOnly } = query
  const searchInput = query.search
  const search = useSearchQuery(searchInput).term
  const pagination = { pageIndex: query.page - 1, pageSize: query.perPage }
  const [panelOpen, setPanelOpen] = useFilterPanelOpen('emerging-threats.filters')
  const [sheetOpen, setSheetOpen] = useState(false)
  const [openId, setOpenId] = useState<string | null>(null)
  const [busyId, setBusyId] = useState<string | null>(null)

  /** Writes filters to the URL; any filter change goes back to the first page. */
  const update = (patch: Partial<ListQuery>) => {
    const current = parseListQuery(new URLSearchParams(window.location.search))
    const next = { ...current, page: 1, ...patch }
    replaceUrlSearch(writeListQuery(new URLSearchParams(window.location.search), next))
  }
  const setLevel = (v: AlertLevel | undefined) => update({ level: v })
  const setPagination = (p: { pageIndex: number; pageSize: number }) =>
    update(
      p.pageSize !== query.perPage
        ? { perPage: p.pageSize, page: 1 }
        : { page: p.pageIndex + 1, perPage: p.pageSize }
    )

  const { data, error, isLoading, mutate } = useEmergingThreats(
    { view, level, state, internetOnly, kevOnly, search, page: query.page, perPage: query.perPage },
    undefined,
    urlSettled
  )
  const rows = useMemo(() => data?.data ?? [], [data])
  const summary = data?.summary

  // Every tile is a one-click filter of the open tab's list, and counts it.
  const strip: MetricStripItem[] = [
    {
      key: 'immediate',
      label: t('emergingThreats.summary.immediate'),
      description: t('emergingThreats.summary.immediateHint'),
      value: summary?.immediate ?? 0,
      tone: 'danger',
      active: level === 'immediate',
      onClick: () => setLevel(level === 'immediate' ? undefined : 'immediate'),
    },
    {
      key: 'untriaged',
      label: t('emergingThreats.summary.untriaged'),
      description: t('emergingThreats.summary.untriagedHint'),
      value: summary?.new ?? 0,
      tone: 'warning',
      active: state === 'new',
      onClick: () => update({ state: state === 'new' ? undefined : 'new' }),
    },
    {
      key: 'digest',
      label: t('emergingThreats.summary.digest'),
      description: t('emergingThreats.summary.digestHint'),
      value: summary?.digest ?? 0,
      active: level === 'digest',
      onClick: () => setLevel(level === 'digest' ? undefined : 'digest'),
    },
    {
      key: 'kev',
      label: t('emergingThreats.summary.kev'),
      description: t('emergingThreats.summary.kevHint'),
      value: summary?.kev ?? 0,
      tone: 'danger',
      active: kevOnly,
      onClick: () => update({ kevOnly: !kevOnly }),
    },
    {
      key: 'internet',
      label: t('emergingThreats.summary.internetFacing'),
      description: t('emergingThreats.summary.internetHint'),
      value: summary?.internet_facing ?? 0,
      tone: 'warning',
      active: internetOnly,
      onClick: () => update({ internetOnly: !internetOnly }),
    },
  ]

  // The tiles count the whole tab, whatever filters apply: when they count
  // nothing the strip stays away, so a filter never pushes the toolbar down.
  const nothingToCount = strip.every((item) => item.value === 0)

  const levelLabel = (l: AlertLevel) => t(`emergingThreats.level.${l}`)
  const activeCount = [level, internetOnly, kevOnly].filter(Boolean).length
  const clearPanel = () => update({ level: undefined, internetOnly: false, kevOnly: false })

  const facetPanel = (
    <FacetPanel activeCount={activeCount} onClearAll={clearPanel}>
      <FacetSection title={t('emergingThreats.filter.level')} selectedCount={level ? 1 : 0}>
        {LEVELS.map((l) => (
          <FacetOption
            key={l}
            label={levelLabel(l)}
            checked={level === l}
            onCheckedChange={(on) => setLevel(on ? l : undefined)}
          />
        ))}
      </FacetSection>
      <div className="px-1">
        <FacetToggle
          label={t('emergingThreats.filter.kevOnly')}
          description={t('emergingThreats.filter.kevOnlyHelp')}
          checked={kevOnly}
          onCheckedChange={(v) => update({ kevOnly: v })}
        />
        <FacetToggle
          label={t('emergingThreats.filter.internetOnly')}
          description={t('emergingThreats.filter.internetOnlyHelp')}
          checked={internetOnly}
          onCheckedChange={(v) => update({ internetOnly: v })}
        />
      </div>
    </FacetPanel>
  )

  const chip = (key: string, text: string, onRemove: () => void) => (
    <RemovableFilterChip
      key={key}
      text={text}
      onRemove={onRemove}
      removeLabel={t('emergingThreats.chip.remove', undefined, { filter: text })}
    />
  )
  const chips = [
    level &&
      chip('level', t('emergingThreats.chip.level', undefined, { value: levelLabel(level) }), () =>
        setLevel(undefined)
      ),
    kevOnly && chip('kev', t('emergingThreats.chip.kev'), () => update({ kevOnly: false })),
    internetOnly &&
      chip('internet', t('emergingThreats.chip.internet'), () => update({ internetOnly: false })),
  ].filter((c): c is React.ReactElement => Boolean(c))

  const move = useCallback(
    async (row: EmergingThreatSummary, target: TargetState) => {
      setBusyId(row.id)
      try {
        await setAlertState(row.id, target)
        toast.success(t(`emergingThreats.toast.${target}`))
        await revalidate()
      } catch (err) {
        toast.error(getErrorMessage(err))
      } finally {
        setBusyId(null)
      }
    },
    [t, revalidate]
  )

  const rowActions = useCallback(
    (row: EmergingThreatSummary): RowAction[] => {
      const busy = busyId === row.id
      const open =
        row.state === 'new' || row.state === 'acknowledged' || row.state === 'remediating'
      const actions: RowAction[] = [
        {
          label: t('emergingThreats.actions.view'),
          icon: PanelRight,
          onClick: () => setOpenId(row.id),
        },
        {
          label: t('emergingThreats.actions.openPage'),
          icon: ExternalLink,
          onClick: () => router.push(detailHref(row.id)),
        },
      ]
      if (row.state === 'new') {
        actions.push({
          label: t('emergingThreats.actions.acknowledge'),
          icon: CheckCheck,
          onClick: () => void move(row, 'acknowledged'),
          disabled: busy,
          disabledReason: busy
            ? t('emergingThreats.actions.busy', 'Update in progress')
            : undefined,
          permission: Permission.FindingsTriage,
          separatorBefore: true,
        })
      }
      if (row.state === 'new' || row.state === 'acknowledged') {
        actions.push({
          label: t('emergingThreats.actions.remediating'),
          icon: Wrench,
          onClick: () => void move(row, 'remediating'),
          disabled: busy,
          disabledReason: busy
            ? t('emergingThreats.actions.busy', 'Update in progress')
            : undefined,
          permission: Permission.FindingsTriage,
          separatorBefore: row.state !== 'new',
        })
      }
      if (row.state !== 'new') {
        actions.push({
          label: t('emergingThreats.actions.reopen'),
          icon: RotateCcw,
          onClick: () => void move(row, 'new'),
          disabled: busy,
          disabledReason: busy
            ? t('emergingThreats.actions.busy', 'Update in progress')
            : undefined,
          permission: Permission.FindingsTriage,
          separatorBefore: !open,
        })
      }
      return actions
    },
    [t, busyId, router, move]
  )

  const allColumns = useMemo<ColumnDef<EmergingThreatSummary>[]>(
    () => [
      {
        id: 'vuln',
        header: t('emergingThreats.col.threat'),
        cell: ({ row }) => <ThreatCell alert={row.original} />,
      },
      {
        id: 'level',
        header: t('emergingThreats.col.level'),
        meta: { cardFigure: true },
        cell: ({ row }) => <LevelBadge level={row.original.level} />,
      },
      {
        id: 'ets',
        header: t('emergingThreats.col.ets'),
        meta: { dropOrder: 2 },
        cell: ({ row }) => (
          <ScoreCell ets={row.original.ets} breakdown={row.original.ets_breakdown} />
        ),
      },
      {
        id: 'exploit',
        header: t('emergingThreats.col.exploit'),
        // The widths below are measured in Vietnamese, the longer headers:
        // a column that would be cut by the table's edge leaves instead.
        meta: { dropOrder: 3 },
        cell: ({ row }) => (
          <ExploitBadges
            inKev={row.original.in_kev}
            ransomware={row.original.kev_ransomware}
            epss={row.original.epss}
          />
        ),
      },
      {
        id: 'affected',
        header: t('emergingThreats.col.affected'),
        // A phone card shows what to do and where first.
        meta: {
          cardFigure: true,
          minWidth: 330,
          sizeReason:
            'hosts, the less certain ones and both marks on one line, measured in Vietnamese',
        },
        cell: ({ row }) => (
          <AffectedCell
            confirmed={row.original.confirmed_hosts}
            likely={row.original.likely_hosts ?? 0}
            possible={row.original.possible_hosts}
            internet={row.original.internet_facing_hosts}
            critical={row.original.critical_hosts ?? 0}
          />
        ),
      },
      {
        id: 'state',
        header: t('emergingThreats.col.state'),
        // A 768 screen (frame about 650) keeps the threat, level, exploit
        // and hosts; the state is in the row menu and on the threat's page.
        meta: { kind: 'status', dropOrder: 4 },
        cell: ({ row }) => <StateBadge state={row.original.state} />,
      },
      {
        id: 'event',
        header: t('emergingThreats.col.lastEvent'),
        meta: { dropOrder: 1 },
        cell: ({ row }) => (
          <LastChangeCell kind={row.original.last_event_kind} at={row.original.event_at} />
        ),
      },
      {
        // Since when the organization knows: the date of the first match.
        id: 'since',
        header: t('emergingThreats.col.since'),
        meta: { kind: 'date', dropOrder: 5 },
        cell: ({ row }) => <DateCell at={row.original.created_at} />,
      },
      {
        id: 'reason',
        header: t('emergingThreats.col.reason'),
        meta: { cardFigure: true },
        cell: ({ row }) => <CloseReason alert={row.original} />,
      },
      {
        id: 'closed',
        header: t('emergingThreats.col.closed'),
        meta: { kind: 'date', dropOrder: 6 },
        cell: ({ row }) => <DateCell at={row.original.closed_at} />,
      },
      {
        id: 'actions',
        header: '',
        enableHiding: false,
        cell: ({ row }) => (
          <div onClick={(e) => e.stopPropagation()}>
            <DataTableRowActions
              title={row.original.vuln_id}
              actions={rowActions(row.original)}
              label={t('emergingThreats.actions.menu', undefined, { vulnId: row.original.vuln_id })}
            />
          </div>
        ),
      },
    ],
    [t, rowActions]
  )
  // A closed threat needs no urgency: it says why and when it closed.
  const columns = useMemo(() => {
    const leftOut = view === 'closed' ? OPEN_COLUMNS : CLOSED_COLUMNS
    return allColumns.filter((c) => !leftOut.includes(c.id ?? ''))
  }, [allColumns, view])

  const stateOptions = VIEW_STATES[view].map((v) => ({
    value: v,
    label: t(`emergingThreats.state.${v}`),
  }))
  const filtered = Boolean(level || state || internetOnly || kevOnly || searchInput)
  const clearFilters = () =>
    update({ level: undefined, state: undefined, internetOnly: false, kevOnly: false, search: '' })
  const tabCount: Record<ThreatView, number | undefined> = {
    affected: summary?.affected,
    unsure: summary?.unsure,
    closed: summary?.closed,
  }

  // No stack of its own: the page's stack sets the gap from the header to the tabs.
  return (
    <>
      <Tabs
        value={view}
        // Another tab keeps no filter: its count says how many it lists.
        onValueChange={(v) =>
          update({
            view: v as ThreatView,
            level: undefined,
            state: undefined,
            internetOnly: false,
            kevOnly: false,
            search: '',
          })
        }
      >
        <TabsList aria-label={t('emergingThreats.tabs.label')}>
          {THREAT_VIEWS.map((v) => (
            <TabsTrigger key={v} value={v}>
              {t(`emergingThreats.tabs.${v}`)}
              <TabsCount value={tabCount[v] ?? null} />
            </TabsTrigger>
          ))}
        </TabsList>
        <TabsContent value={view} className="flex flex-col gap-4">
          {view !== 'closed' && (
            <MetricStrip
              items={strip}
              loading={isLoading && !data}
              // A failed read has no counts: "—" with the reason, never zeros.
              error={
                error && !data ? t('common.table.countUnavailable', 'Could not count') : undefined
              }
              listFirst
              listEmpty={nothingToCount}
            />
          )}
          <ListTitleRow
            title={t(`emergingThreats.tabs.${view}`)}
            count={
              <ListCount
                total={data?.total ?? 0}
                loading={!data && !error}
                failed={!data && Boolean(error)}
                label={t('emergingThreats.count', undefined, { count: data?.total ?? 0 })}
              />
            }
          />
          <div className="flex items-start">
            <FilterPanelSlot
              open={panelOpen}
              id={PANEL_ID}
              label={t('emergingThreats.filter.panel')}
            >
              {facetPanel}
            </FilterPanelSlot>
            <div className="min-w-0 flex-1">
              <DataTable
                columns={columns}
                data={rows}
                showSearch={false}
                search={{
                  value: searchInput,
                  onChange: (v: string) => update({ search: v }),
                  placeholder: t('emergingThreats.filter.searchPlaceholder'),
                  label: t('emergingThreats.filter.search'),
                }}
                filterToggle={{
                  open: panelOpen,
                  onToggle: () => setPanelOpen((o) => !o),
                  onOpenSheet: () => setSheetOpen(true),
                  activeCount,
                  controlsId: PANEL_ID,
                }}
                toolbarStart={
                  <FilterSelect<AlertState | ''>
                    label={t('emergingThreats.filter.state')}
                    value={state ?? ''}
                    allValue=""
                    allLabel={t('emergingThreats.filter.stateAll')}
                    options={stateOptions}
                    onChange={(v) => update({ state: v || undefined })}
                  />
                }
                toolbarBelow={
                  chips.length > 0 ? (
                    <FilterChipsRow
                      label={t('emergingThreats.filter.active')}
                      chips={chips}
                      onClearAll={chips.length > 1 ? clearPanel : undefined}
                    />
                  ) : undefined
                }
                pinActions
                // The same columns in every tab, whatever the rows hold.
                initialColumnVisibility={HIDDEN_COLUMNS}
                isLoading={isLoading && !data}
                errorState={
                  error ? (
                    <ErrorState
                      title={t('emergingThreats.loadError')}
                      error={error}
                      onRetry={() => void mutate()}
                    />
                  ) : undefined
                }
                manualPagination
                rowCount={data?.total ?? 0}
                pageCount={data ? Math.max(1, data.total_pages) : 1}
                pagination={pagination}
                onPaginationChange={setPagination}
                getRowId={(r) => r.id}
                onRowClick={(r) => setOpenId(r.id)}
                defaultDensity="compact"
                isFiltered={filtered}
                onClearFilters={clearFilters}
                emptyState={{
                  nothingYet: (
                    <EmptyState
                      icon={Siren}
                      title={t(`emergingThreats.empty.${view}`)}
                      description={t(`emergingThreats.empty.${view}Hint`)}
                      card
                    />
                  ),
                  noMatch: { title: t('emergingThreats.empty.noMatch') },
                }}
              />
            </div>
          </div>
        </TabsContent>
      </Tabs>

      <FilterSheet
        open={sheetOpen}
        onOpenChange={setSheetOpen}
        title={t('emergingThreats.filter.panel')}
        resultLabel={t('emergingThreats.filter.show', undefined, { count: data?.total ?? 0 })}
      >
        {facetPanel}
      </FilterSheet>

      <EmergingThreatSheet alertId={openId} onClose={() => setOpenId(null)} />
    </>
  )
}

/** The columns only an open or only a closed threat has. */
const OPEN_COLUMNS = ['level', 'ets', 'state', 'event']
const CLOSED_COLUMNS = ['reason', 'closed']
/** Shown under Display: with them the others would come and go with the rows. */
const HIDDEN_COLUMNS = { ets: false, event: false }

function DateCell({ at }: { at: string | null }) {
  if (!at) return <EmptyCell />
  const day = new Date(at)
  // The year only when it is another one.
  const year = day.getFullYear() === new Date().getFullYear() ? undefined : 'numeric'
  return (
    <span className="whitespace-nowrap text-sm tabular-nums" title={formatDate(day)}>
      {formatDate(day, { day: 'numeric', month: 'short', year })}
    </span>
  )
}
