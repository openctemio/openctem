'use client'

import type { ScanZone } from '@/lib/api/scan-zone-types'
import type * as React from 'react'
import { useMemo } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { Progress } from '@/components/ui/progress'
import { useTranslation } from '@/context/i18n-provider'
import {
  DataTable,
  DataTableColumnHeader,
  StackedCell,
  type DataTableRowGroups,
  type DataTableSelectMode,
  type FilterPanelToggleProps,
  type DataTableSearch,
} from '@/features/shared'
import type { DataTableBulk } from '@/features/shared/components/data-table/data-table-selection'
import { EmptyCell } from '@/features/shared/components/empty-cell'

import { cn } from '@/lib/utils'
import { BreakText } from '@/features/shared/components/break-text'
import type { Sensor } from '@/lib/api/sensor-types'
import { sensorRoleOf } from '@/lib/api/sensor-types'
import { SensorStatusLine, SensorStatusPill, sensorStatus, statusHover } from './sensor-status'
import {
  SensorHostCell,
  SensorKeyCell,
  SensorOutboxCell,
  SensorToolsCell,
  SensorVersionCell,
} from './sensor-cells'
import { SensorMobileCard } from './sensor-mobile-card'
import { SensorRowMenu, type SensorRowHandlers } from './sensor-row-menu'
import { SensorContentCell } from './sensor-content-cells'
import { dispatchTools, sensorJobLoad } from '../lib/capabilities'
import { displayOf, sortRank, zoneNamesBySensor } from '../lib/display-state'
import { sensorName } from '../lib/format'
import { worstContentState } from '../lib/content'
import { normalizeSensorVersion } from '../lib/sensor-version'
import { isOneShotSensor, type FleetThresholds } from '../lib/sensor-state'
import { sensorPolicyOf, type ReleaseChannel } from '../lib/fleet'
import { SensorLocalPolicyBadge } from './sensor-local-policy-section'
import { TABLE_PAGE_SIZES } from '@/lib/page-size-options'
import { formatPercent } from '@/lib/format-metric'
import { formatNumber } from '@/lib/app-locale'

interface SensorTableProps extends SensorRowHandlers {
  sensors: Sensor[]
  /**
   * The bulk actions of the page (Disable, Delete). Left out for a user who
   * may do neither: the table then has no checkbox column.
   */
  bulk?: DataTableBulk<Sensor>
  /** Phone select mode held by the page (Select is in the page's More). */
  selectMode?: DataTableSelectMode
  /** Bump to clear the selection (e.g. after a bulk delete). */
  resetSelectionKey?: number
  search?: DataTableSearch
  toolbarStart?: React.ReactNode
  toolbarEnd?: React.ReactNode
  /** The active filter chips, in their own row under the toolbar. */
  toolbarBelow?: React.ReactNode
  filterToggle?: FilterPanelToggleProps
  /** The fleet is being read for the first time: skeleton rows under the toolbar. */
  isLoading?: boolean
  /** The fleet read failed: the error takes the rows' place, with Retry. */
  error?: unknown
  onRetry?: () => void
  /** A search or a filter narrows the list (an empty list is then "no match"). */
  isFiltered?: boolean
  onClearFilters?: () => void
  /** State ladder thresholds from GET /sensors/stats. */
  thresholds?: FleetThresholds
  /** The current time (useNow). */
  now: number
  /** Release channel from GET /sensors/stats. */
  channel: ReleaseChannel
  /** Group header rows (zone, role, version). */
  rowGroups?: DataTableRowGroups<Sensor>
  /** The scan zones: with any, the list has a Zone column. */
  zones?: Pick<ScanZone, 'id' | 'name' | 'sensor_ids'>[]
}

/** CPU / memory as reported; a sensor that reports nothing shows a dash, not 0%. */
function UsageCell({ percent, title }: { percent: number; title: string }) {
  if (!percent) return <EmptyCell className="text-sm" title={title} />
  return (
    <div className="flex w-24 items-center gap-2">
      <span className="w-8 text-xs tabular-nums">{formatPercent(percent)}</span>
      <Progress value={percent} className="h-1.5 flex-1" />
    </div>
  )
}

/**
 * Off by default, available under Display: the outbox, key, local policy and
 * content columns (most rows read "not reported" or "never expires"; a
 * problem in any of them is the row's reason beside its state instead),
 * metrics most sensors do not report yet (CPU, memory, region) and the role,
 * which the Role filter and grouping carry.
 */
const HIDDEN_BY_DEFAULT = {
  host: false,
  tools: false,
  outbox: false,
  key: false,
  policy: false,
  content: false,
  type: false,
  cpuUsage: false,
  memoryUsage: false,
  region: false,
}

/** The jobs a sensor runs now: a number, "idle", or a dash when it takes none. */
function SensorListJobs({
  sensor,
  now,
  thresholds,
}: {
  sensor: Sensor
  now: number
  thresholds?: FleetThresholds
}) {
  const { t } = useTranslation()
  const { state } = displayOf(sensor, now, thresholds)
  if (isOneShotSensor(sensor) || (state !== 'working' && state !== 'needs_attention')) {
    return <span className="text-sm text-muted-foreground">{'\u2013'}</span>
  }
  const jobs = sensorJobLoad(sensor)
  return (
    <span
      className={cn(
        'text-sm tabular-nums',
        jobs.over > 0 ? 'text-warning' : jobs.running === 0 && 'text-muted-foreground'
      )}
      title={t('sensors.table.jobsCapacity', undefined, {
        running: jobs.running,
        capacity: jobs.capacity,
      })}
    >
      {jobs.running === 0 ? t('sensors.table.idle') : formatNumber(jobs.running)}
    </span>
  )
}

const getSensorId = (a: Sensor) => a.id

const NO_ZONES: Pick<ScanZone, 'id' | 'name' | 'sensor_ids'>[] = []

export function SensorTable({
  sensors,
  onViewSensor,
  onEditSensor,
  onActivateSensor,
  onDeactivateSensor,
  onDeleteSensor,
  onRegenerateKey,
  onRevokeSensor,
  bulk,
  selectMode,
  resetSelectionKey,
  search,
  toolbarStart,
  toolbarEnd,
  toolbarBelow,
  filterToggle,
  isLoading,
  error,
  onRetry,
  isFiltered,
  onClearFilters,
  thresholds,
  now,
  channel,
  rowGroups,
  zones = NO_ZONES,
}: SensorTableProps) {
  const { t } = useTranslation()
  const zoneNames = useMemo(() => zoneNamesBySensor(zones), [zones])
  const handlers = useMemo<SensorRowHandlers>(
    () => ({
      onViewSensor,
      onEditSensor,
      onActivateSensor,
      onDeactivateSensor,
      onDeleteSensor,
      onRegenerateKey,
      onRevokeSensor,
    }),
    [
      onViewSensor,
      onEditSensor,
      onActivateSensor,
      onDeactivateSensor,
      onDeleteSensor,
      onRegenerateKey,
      onRevokeSensor,
    ]
  )
  const columns = useMemo<ColumnDef<Sensor>[]>(
    () => [
      // A cell's second fact goes on a line under its first (a mark under
      // the name, a reason under the state) rather than cut beside it. The
      // checkbox column is the table's own (`bulk`).
      {
        id: 'name',
        // The row's identity: frozen at the start while the table scrolls sideways.
        meta: { kind: 'name', pin: 'start', label: t('sensors.table.col.sensor') },
        enableHiding: false,
        accessorFn: (a) => a.name,
        sortingFn: (a, b) => a.original.name.localeCompare(b.original.name),
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('sensors.table.col.sensor')} />
        ),
        cell: ({ row }) => {
          const address = row.original.ip_address || row.original.hostname
          return (
            <StackedCell
              primary={
                <span data-slot="sensor-name" className="block truncate font-medium">
                  {sensorName(row.original, t)}
                </span>
              }
              secondary={
                address ? (
                  <span className="block font-mono [overflow-wrap:anywhere]">
                    <BreakText>{address}</BreakText>
                  </span>
                ) : undefined
              }
            />
          )
        },
      },
      ...(zones.length > 0
        ? [
            {
              id: 'zone',
              meta: { kind: 'text', dropOrder: 2, label: t('sensors.table.col.zone') },
              accessorFn: (a: Sensor) => zoneNames.get(a.id) ?? '',
              header: ({ column }) => (
                <DataTableColumnHeader column={column} title={t('sensors.table.col.zone')} />
              ),
              cell: ({ row }) => (
                <span className="block whitespace-normal break-words text-sm">
                  {zoneNames.get(row.original.id) ?? (
                    <span className="text-muted-foreground">{t('sensors.table.noZone')}</span>
                  )}
                </span>
              ),
            } satisfies ColumnDef<Sensor>,
          ]
        : []),
      {
        id: 'host',
        meta: {
          kind: 'text',
          dropOrder: 1,
          label: t('sensors.table.col.host', 'Host'),
        },
        accessorFn: (a) => a.hostname || a.ip_address || '',
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('sensors.table.col.host', 'Host')} />
        ),
        cell: ({ row }) => <SensorHostCell sensor={row.original} />,
      },
      {
        id: 'status',
        meta: { kind: 'text', label: t('sensors.table.col.status') },
        // Sort as the list is ordered: offline, needs attention, then the rest.
        accessorFn: (a) => sortRank(displayOf(a, now, thresholds).state),
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('sensors.table.col.status')} />
        ),
        cell: ({ row }) => {
          const ctx = { now, thresholds, channel }
          const { line } = sensorStatus(row.original, ctx, t)
          return (
            <span
              className="block min-w-0"
              title={statusHover(row.original, line)}
              data-slot="sensor-status"
            >
              <StackedCell
                primary={<SensorStatusPill sensor={row.original} {...ctx} />}
                secondary={line ? <SensorStatusLine sensor={row.original} {...ctx} /> : undefined}
              />
            </span>
          )
        },
      },
      {
        id: 'version',
        // The release and its tag are one whole value (decision D6): the
        // column is never cut ("v0.... Uns...") beside a wider Host; when the
        // row is short the Host column gives way, then drops (dropOrder 1).
        meta: {
          kind: 'status',
          dropOrder: 4,
          label: t('sensors.table.col.version'),
        },
        accessorFn: (a) => normalizeSensorVersion(a.version) ?? '',
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('sensors.table.col.version')} />
        ),
        cell: ({ row }) => <SensorVersionCell sensor={row.original} channel={channel} inline />,
      },
      {
        id: 'jobs',
        meta: {
          kind: 'text',
          dropOrder: 3,
          label: t('sensors.table.col.jobs'),
        },
        // current_jobs is what the API reports; it never sent active_jobs.
        accessorFn: (a) => a.current_jobs ?? 0,
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('sensors.table.col.jobs')} />
        ),
        cell: ({ row }) => (
          <SensorListJobs sensor={row.original} now={now} thresholds={thresholds} />
        ),
      },
      {
        id: 'outbox',
        meta: { kind: 'text', label: t('sensors.table.col.outbox') },
        accessorFn: (a) => a.outbox?.pending_count ?? -1,
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('sensors.table.col.outbox')} />
        ),
        cell: ({ row }) => <SensorOutboxCell sensor={row.original} inline />,
      },
      {
        id: 'key',
        meta: { kind: 'text', label: t('sensors.table.col.key') },
        accessorFn: (a) =>
          a.key_expires_at ? new Date(a.key_expires_at).getTime() : Number.MAX_SAFE_INTEGER,
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('sensors.table.col.key')} />
        ),
        cell: ({ row }) => (
          <span className="flex min-w-0 items-center whitespace-nowrap [&>span]:flex-nowrap">
            <SensorKeyCell sensor={row.original} now={now} />
          </span>
        ),
      },
      {
        id: 'tools',
        meta: {
          kind: 'text',
          dropOrder: 2,
          label: t('sensors.table.col.tools'),
        },
        accessorFn: (a) => dispatchTools(a).join(', '),
        enableSorting: false,
        header: t('sensors.table.col.tools'),
        cell: ({ row }) => <SensorToolsCell tools={dispatchTools(row.original)} />,
      },
      {
        id: 'policy',
        meta: {
          kind: 'status',
          label: t('sensors.table.col.localPolicy'),
        },
        accessorFn: (a) => sensorPolicyOf(a),
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('sensors.table.col.policy')} />
        ),
        cell: ({ row }) => <SensorLocalPolicyBadge sensor={row.original} />,
      },
      {
        id: 'content',
        meta: { kind: 'text', label: t('sensors.table.col.content') },
        accessorFn: (a) => worstContentState(a.content) ?? '',
        enableSorting: false,
        header: t('sensors.table.col.content'),
        cell: ({ row }) => <SensorContentCell sensor={row.original} now={now} />,
      },
      {
        id: 'type',
        meta: { kind: 'text', label: t('sensors.table.col.role') },
        accessorFn: (a) => a.type,
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('sensors.table.col.role')} />
        ),
        cell: ({ row }) => (
          <span className="block truncate text-sm">
            {sensorRoleOf(row.original.type) === 'collector'
              ? t('sensors.table.roleCollector')
              : t('sensors.table.roleScanner')}
            <span className="text-muted-foreground">
              {', '}
              {t(`sensors.table.type.${row.original.type}`, row.original.type)}
            </span>
          </span>
        ),
      },
      {
        id: 'cpuUsage',
        meta: { kind: 'text', label: t('sensors.table.col.cpu') },
        accessorFn: (a) => a.cpu_percent || 0,
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('sensors.table.col.cpu')} />
        ),
        cell: ({ getValue }) => (
          <UsageCell
            percent={getValue<number>()}
            title={t('sensors.table.cpuEmptyTitle', 'The sensor reports no CPU usage')}
          />
        ),
      },
      {
        id: 'memoryUsage',
        meta: { kind: 'text', label: t('sensors.table.col.memory') },
        accessorFn: (a) => a.memory_percent || 0,
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('sensors.table.col.memory')} />
        ),
        cell: ({ getValue }) => (
          <UsageCell
            percent={getValue<number>()}
            title={t('sensors.table.memoryEmptyTitle', 'The sensor reports no memory usage')}
          />
        ),
      },
      {
        id: 'region',
        meta: { kind: 'text', label: t('sensors.table.col.region') },
        // Only what the sensor reported; nothing invented.
        accessorFn: (a) => a.region || '',
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('sensors.table.col.region')} />
        ),
        cell: ({ getValue }) =>
          getValue<string>() ? (
            <span className="block truncate text-sm">{getValue<string>()}</span>
          ) : (
            <EmptyCell
              className="text-sm"
              title={t('sensors.table.regionEmptyTitle', 'The sensor has not reported a region')}
            />
          ),
      },
      {
        id: 'actions',
        meta: { kind: 'actions' },
        enableSorting: false,
        enableHiding: false,
        cell: ({ row }) => <SensorRowMenu sensor={row.original} {...handlers} />,
      },
    ],
    [handlers, thresholds, now, channel, zones.length, zoneNames, t]
  )

  return (
    <DataTable
      columns={columns}
      data={sensors}
      getRowId={getSensorId}
      showSearch={false}
      onRowClick={onViewSensor}
      // No bulk action for this user: no checkbox column either.
      bulk={bulk}
      selectMode={selectMode}
      resetSelectionKey={resetSelectionKey}
      showSelectionCount={false}
      filterToggle={filterToggle}
      search={search}
      toolbarStart={toolbarStart}
      toolbarEnd={toolbarEnd}
      toolbarBelow={toolbarBelow}
      // The first read: skeleton rows under a toolbar that stays mounted. A
      // failed read keeps the toolbar too; the error takes the rows' place.
      isLoading={isLoading}
      error={error}
      onRetry={onRetry}
      errorTitle={t('sensors.list.errorTitle')}
      isFiltered={isFiltered}
      onClearFilters={onClearFilters}
      // A fleet with no sensor at all is the page's own first-run block
      // (how to add one), so an empty table here is always "no match".
      emptyState={{
        nothingYet: null,
        noMatch: {
          title: t('sensors.table.emptyMessage'),
          hint: t('sensors.table.emptyDescription'),
        },
      }}
      initialColumnVisibility={HIDDEN_BY_DEFAULT}
      // A fleet is small; grouping reads best on one page.
      pageSize={50}
      // A pager only when the fleet does not fit the smallest page: never
      // "Showing 1 to 1 of 1" and "Page 1 of 1" over one sensor.
      showPagination={sensors.length > TABLE_PAGE_SIZES[0]}
      paginationNoun={t('sensors.list.noun', 'sensors')}
      rowGroups={rowGroups}
      mobileRow={(sensor, selection) => (
        <SensorMobileCard
          sensor={sensor}
          now={now}
          thresholds={thresholds}
          channel={channel}
          onOpen={onViewSensor}
          zone={
            zones.length > 0 ? (zoneNames.get(sensor.id) ?? t('sensors.table.noZone')) : undefined
          }
          selection={selection}
          actions={<SensorRowMenu sensor={sensor} {...handlers} />}
        />
      )}
    />
  )
}
