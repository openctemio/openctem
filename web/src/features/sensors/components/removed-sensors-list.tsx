'use client'

import type { ReactNode } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { Archive, Trash2 } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import {
  DataTable,
  DataTableColumnHeader,
  EmptyCell,
  EmptyState,
  StackedCell,
} from '@/features/shared'
import type { DataTableSearch } from '@/features/shared/components/data-table/data-table'
import type { ScanZone } from '@/lib/api/scan-zone-types'
import type { Sensor } from '@/lib/api/sensor-types'
import { formatDate } from '@/lib/app-locale'

import { sensorName } from '../lib/format'
import { sensorActions } from '../lib/sensor-actions'
import { useSensorActionPerms } from '../lib/use-sensor-action-perms'
import { SensorStateBadge } from './sensor-state-badge'

export interface RemovedSensorsListProps {
  sensors: Sensor[]
  zones?: Pick<ScanZone, 'name' | 'sensor_ids'>[]
  now: number
  isLoading?: boolean
  error?: unknown
  onRetry?: () => void
  onView: (sensor: Sensor) => void
  /** Delete for good; the page asks before it does. */
  onDelete: (sensor: Sensor) => void
  /** The page's search and status picker: the way back to the fleet. */
  search?: DataTableSearch
  toolbarStart?: ReactNode
  /** The active filter chips, above the rows. */
  toolbarBelow?: ReactNode
}

/**
 * The removed sensors: they take no job and count nowhere, so they are listed
 * only under their filter, with when and by whom they were removed.
 */
export function RemovedSensorsList({
  sensors,
  zones = [],
  now,
  isLoading,
  error,
  onRetry,
  onView,
  onDelete,
  search,
  toolbarStart,
  toolbarBelow,
}: RemovedSensorsListProps) {
  const { t } = useTranslation()
  const perms = useSensorActionPerms()
  const host = (s: Sensor) => s.ip_address || s.hostname || ''
  const zoneNames = (s: Sensor) =>
    zones
      .filter((z) => z.sensor_ids.includes(s.id))
      .map((z) => z.name)
      .join(', ')
  const deleteButton = (s: Sensor) =>
    sensorActions(s, perms).deleteForGood && (
      <Button
        type="button"
        variant="outline"
        size="sm"
        onClick={() => onDelete(s)}
        aria-label={t('sensors.removed.deleteLabel', undefined, { name: sensorName(s, t) })}
      >
        <Trash2 className="h-4 w-4" aria-hidden />
        {t('sensors.table.action.deleteForGood')}
      </Button>
    )
  const state = (s: Sensor) => (
    <StackedCell
      primary={<SensorStateBadge sensor={s} now={now} />}
      secondary={formatDate(s.removed_at, undefined, undefined, '')}
    />
  )

  const columns: ColumnDef<Sensor>[] = [
    {
      id: 'name',
      meta: { kind: 'name', label: t('sensors.removed.col.sensor') },
      accessorFn: (s) => `${s.name} ${host(s)}`,
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title={t('sensors.removed.col.sensor')} />
      ),
      cell: ({ row }) => (
        <StackedCell primary={sensorName(row.original, t)} secondary={host(row.original)} />
      ),
    },
    {
      id: 'zone',
      meta: { kind: 'text', label: t('sensors.removed.col.zone') },
      accessorFn: zoneNames,
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title={t('sensors.removed.col.zone')} />
      ),
      cell: ({ row }) =>
        zoneNames(row.original) || <EmptyCell title={t('sensors.removed.noZone')} />,
    },
    {
      id: 'status',
      meta: { kind: 'text', label: t('sensors.table.col.status') },
      accessorFn: (s) => s.removed_at ?? '',
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title={t('sensors.table.col.status')} />
      ),
      cell: ({ row }) => state(row.original),
    },
    {
      id: 'removed_by',
      meta: { kind: 'owner', label: t('sensors.removed.col.removedBy') },
      accessorFn: (s) => s.removed_by_name ?? '',
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title={t('sensors.removed.col.removedBy')} />
      ),
      cell: ({ row }) =>
        row.original.removed_by_name || <EmptyCell title={t('sensors.removed.noRemover')} />,
    },
    {
      id: 'actions',
      meta: {
        kind: 'actions',
        width: 180,
        sizeReason: 'One labelled button, not an icon menu.',
      },
      header: () => <span className="sr-only">{t('sensors.removed.col.actions')}</span>,
      cell: ({ row }) => deleteButton(row.original),
    },
  ]

  return (
    <DataTable
      columns={columns}
      data={sensors}
      caption={t('sensors.removed.caption')}
      isLoading={isLoading}
      error={error}
      onRetry={onRetry}
      errorTitle={t('sensors.removed.errorTitle')}
      search={search}
      searchPlaceholder={t('sensors.removed.search')}
      toolbarStart={toolbarStart}
      showColumnToggle={false}
      toolbarBelow={toolbarBelow}
      emptyState={<EmptyState card={false} icon={Archive} title={t('sensors.removed.empty')} />}
      onRowClick={onView}
      mobileRow={(s) => (
        <div className="flex flex-col gap-2 p-3">
          <div className="flex items-start justify-between gap-3">
            <button
              type="button"
              className="min-w-0 rounded-sm text-start focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
              onClick={() => onView(s)}
            >
              <StackedCell primary={sensorName(s, t)} secondary={host(s)} />
            </button>
            {state(s)}
          </div>
          {s.removed_by_name && (
            <p className="text-cap text-muted-foreground">
              {t('sensors.removed.by', undefined, { name: s.removed_by_name })}
            </p>
          )}
          <div>{deleteButton(s)}</div>
        </div>
      )}
    />
  )
}
