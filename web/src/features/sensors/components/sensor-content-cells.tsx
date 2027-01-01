'use client'

import { useState } from 'react'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import { useTranslation } from '@/context/i18n-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import { refreshFleetContent } from '@/lib/api/sensor-content-hooks'
import type { Sensor } from '@/lib/api/sensor-types'

import { SensorTag } from './sensor-cells'
import {
  CONTENT_STATE_META,
  contentAgeText,
  contentLabel,
  contentState,
  contentStateLabel,
  worstContentState,
} from '../lib/content'

/**
 * The list's content column: the worst state of the sensor's scanner content
 * (RFC-031), every item on hover. A dash when the sensor reports none.
 */
export function SensorContentCell({
  sensor,
  now,
}: {
  sensor: Pick<Sensor, 'content'>
  now: number
}) {
  const { t } = useTranslation()
  const worst = worstContentState(sensor.content)
  if (!worst)
    return (
      <EmptyCell
        className="text-sm"
        title={t('sensors.content.emptyTitle', 'The sensor reports no content packs')}
      />
    )
  const meta = CONTENT_STATE_META[worst]
  const title = (sensor.content ?? [])
    .map((c) => {
      const age = contentAgeText(c, now, t)
      return `${contentLabel(c.name, t)}: ${contentStateLabel(contentState(c), t)}${c.version ? `, ${c.version}` : ''}${age ? `, ${age}` : ''}`
    })
    .join('\n')
  return (
    <SensorTag tone={meta.tone} title={title}>
      {contentStateLabel(worst, t)}
    </SensorTag>
  )
}

/** Active sensors that can take a refresh_content command. */
export function contentRefreshTargets(sensors: Sensor[]): Sensor[] {
  return sensors.filter((s) => s.content_refresh_supported && s.status === 'active')
}

/**
 * Fleet-wide "Refresh content" (admin-only, sensors:write): asks every sensor
 * that manages its content to refresh it now, after a confirmation that says
 * how many will be asked. The list's "..." menu opens it, and offers it only
 * when a sensor can take it.
 */
export function FleetContentRefreshDialog({
  sensors,
  open,
  onOpenChange,
  onDone,
}: {
  sensors: Sensor[]
  open: boolean
  onOpenChange: (open: boolean) => void
  onDone?: () => void
}) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  const targets = contentRefreshTargets(sensors)

  const confirm = async () => {
    setBusy(true)
    try {
      const res = await refreshFleetContent()
      toast.success(
        t(
          res.commands_created === 1
            ? 'sensors.contentCells.requested.one'
            : 'sensors.contentCells.requested.other',
          undefined,
          { count: res.commands_created }
        ) +
          (res.skipped
            ? ` ${t('sensors.contentCells.skipped', undefined, { count: res.skipped })}`
            : '.')
      )
      onOpenChange(false)
      onDone?.()
    } catch (err) {
      toast.error(getErrorMessage(err, t('sensors.contentCells.error')))
    } finally {
      setBusy(false)
    }
  }

  return (
    <ConfirmDialog
      open={open}
      onOpenChange={onOpenChange}
      title={t('sensors.contentCells.confirmTitle')}
      desc={t(
        targets.length === 1
          ? 'sensors.contentCells.confirmDesc.one'
          : 'sensors.contentCells.confirmDesc.other',
        undefined,
        { count: targets.length }
      )}
      confirmText={t('sensors.contentCells.refresh')}
      handleConfirm={confirm}
      isLoading={busy}
    />
  )
}
