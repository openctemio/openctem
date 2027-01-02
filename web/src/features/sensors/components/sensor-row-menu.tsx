'use client'

import { useState } from 'react'
import { Ban, Eye, Pause, Play, RefreshCw, Trash2 } from 'lucide-react'

import { useTranslation } from '@/context/i18n-provider'
import { DataTableRowActions, type RowAction } from '@/features/shared'
import type { Sensor } from '@/lib/api/sensor-types'
import { Permission, useHasPermission } from '@/lib/permissions'

import { sensorName } from '../lib/format'
import { sensorActions } from '../lib/sensor-actions'
import { isOneShotSensor } from '../lib/sensor-state'
import { useSensorActionPerms } from '../lib/use-sensor-action-perms'
import { RepairSensorDialog } from './sensor-repair-dialog'

export interface SensorRowHandlers {
  onViewSensor: (sensor: Sensor) => void
  /** Resume a sensor that was disabled before pausing existed, or a paused one. */
  onActivateSensor: (sensor: Sensor) => void
  /** Pause. */
  onDeactivateSensor: (sensor: Sensor) => void
  /** Delete for good (a removed sensor only). */
  onDeleteSensor: (sensor: Sensor) => void
  /** Remove (the same action as the drawer's menu). */
  onRevokeSensor: (sensor: Sensor) => void
}

/**
 * A sensor's row menu, one component for the table row and the phone card:
 * Pause or Resume, Pair again, Remove; a removed sensor offers Delete for
 * good. Each item shows only with its permission and where the sensor's state
 * allows it (`sensorActions`); a viewer with none of them gets View details.
 * Every item opens the page's own dialog, which keeps its confirmation.
 */
export function SensorRowMenu({ sensor, ...on }: { sensor: Sensor } & SensorRowHandlers) {
  const { t } = useTranslation()
  const can = sensorActions(sensor, useSensorActionPerms())
  const canPair =
    useHasPermission(Permission.SensorsPair) &&
    sensor.status !== 'revoked' &&
    !isOneShotSensor(sensor)
  const [pairing, setPairing] = useState(false)
  const actions: RowAction[] = []
  if (can.pause)
    actions.push({
      label: t('sensors.table.action.pause'),
      icon: Pause,
      onClick: () => on.onDeactivateSensor(sensor),
    })
  if (can.resume)
    actions.push({
      label: t('sensors.table.action.resume'),
      icon: Play,
      onClick: () => on.onActivateSensor(sensor),
    })
  if (canPair)
    actions.push({
      label: t('sensors.repair.menu'),
      icon: RefreshCw,
      onClick: () => setPairing(true),
    })
  if (can.remove)
    actions.push({
      label: t('sensors.table.action.remove'),
      icon: Ban,
      onClick: () => on.onRevokeSensor(sensor),
      destructive: true,
      separatorBefore: true,
    })
  if (can.deleteForGood)
    actions.push({
      label: t('sensors.table.action.deleteForGood'),
      icon: Trash2,
      onClick: () => on.onDeleteSensor(sensor),
      destructive: true,
    })
  if (actions.length === 0)
    actions.push({
      label: t('sensors.table.action.viewDetails'),
      icon: Eye,
      onClick: () => on.onViewSensor(sensor),
    })
  return (
    <>
      <DataTableRowActions
        title={sensorName(sensor, t)}
        label={t('common.rowActions.actionsFor', 'Actions for {name}', {
          name: sensorName(sensor, t),
        })}
        actions={actions}
      />
      {pairing && <RepairSensorDialog sensor={sensor} open onOpenChange={setPairing} />}
    </>
  )
}
