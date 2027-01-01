'use client'

import { sensorName } from '../lib/format'
import type * as React from 'react'

import { Checkbox } from '@/components/ui/checkbox'
import { useTranslation } from '@/context/i18n-provider'
import type { MobileRowSelection } from '@/features/shared'
import type { Sensor } from '@/lib/api/sensor-types'

import { SensorStatusLine, SensorStatusPill } from './sensor-status'
import type { FleetThresholds } from '../lib/sensor-state'
import type { ReleaseChannel } from '../lib/fleet'

/**
 * A sensor on a phone, in fixed slots so every card reads the same way:
 *
 *   [ ] Name ............................ Status  [...]
 *       the one reason, when there is one
 *       zone, address
 *
 * A tap on the card opens the sensor (the row menu's "View details" does the
 * same for a keyboard); the checkbox (in select mode) and the row menu act on
 * their own.
 */
export function SensorMobileCard({
  sensor,
  now,
  thresholds,
  channel,
  onOpen,
  zone,
  selection,
  actions,
}: {
  sensor: Sensor
  /** Its zone names, or "Not assigned"; left out when there are no zones. */
  zone?: string
  now: number
  thresholds?: FleetThresholds
  channel: ReleaseChannel
  onOpen: (sensor: Sensor) => void
  /** The table's selection for this row (select mode on a phone). */
  selection?: MobileRowSelection
  /** The row menu, the same one the table row has. */
  actions?: React.ReactNode
}) {
  const { t } = useTranslation()
  const status = { sensor, now, thresholds, channel }
  const where = [zone, sensor.ip_address || sensor.hostname].filter(Boolean).join(', ')

  return (
    <div
      data-slot="sensor-card"
      data-state={selection?.selected ? 'selected' : undefined}
      className="flex w-full min-w-0 cursor-pointer items-start gap-3 px-3 py-3 hover:bg-muted/50 data-[state=selected]:bg-muted"
      onClick={(e) => {
        if (
          (e.target as HTMLElement).closest('button, a[href], [role="checkbox"], [role="menuitem"]')
        )
          return
        onOpen(sensor)
      }}
    >
      {selection?.selectable && (
        <Checkbox
          className="mt-0.5 shrink-0"
          checked={selection.selected}
          onCheckedChange={(v) => selection.onSelectedChange(!!v)}
          aria-label={t('sensors.table.selectNamed', 'Select sensor {name}', {
            name: sensorName(sensor, t),
          })}
        />
      )}
      <div className="flex min-w-0 flex-1 flex-col gap-1">
        <div className="flex w-full items-start gap-2">
          <span
            data-slot="sensor-card-title"
            data-cut-tooltip
            title={sensorName(sensor, t)}
            className="min-w-0 flex-1 truncate font-medium"
          >
            {sensorName(sensor, t)}
          </span>
          <SensorStatusPill {...status} />
          {actions && <div className="-my-1 shrink-0">{actions}</div>}
        </div>
        <SensorStatusLine {...status} className="text-xs text-muted-foreground" />
        {where && (
          <span className="text-xs text-muted-foreground [overflow-wrap:anywhere]">{where}</span>
        )}
      </div>
    </div>
  )
}
