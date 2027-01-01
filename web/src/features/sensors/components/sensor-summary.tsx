'use client'

import { AlertCircle, AlertTriangle, CheckCircle2 } from 'lucide-react'

import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { formatNumber } from '@/lib/app-locale'
import type { Sensor } from '@/lib/api/sensor-types'
import { cn } from '@/lib/utils'

import { displayOf, type ListSummary } from '../lib/display-state'
import type { Tr } from '../lib/format'
import type { FleetThresholds } from '../lib/sensor-state'

/** "2 days", "3 hours", "5 minutes": how long, in whole words. */
function ageWords(iso: string, now: number): string {
  const seconds = Math.max(0, (now - new Date(iso).getTime()) / 1000)
  const [value, unit] =
    seconds >= 86_400
      ? [seconds / 86_400, 'day']
      : seconds >= 3600
        ? [seconds / 3600, 'hour']
        : [Math.max(1, seconds / 60), 'minute']
  return formatNumber(Math.floor(value), { style: 'unit', unit, unitDisplay: 'long' })
}

/** What is wrong with the sensor the sentence names. */
function sensorSentence(
  sensor: Sensor | null,
  now: number,
  thresholds: FleetThresholds | undefined,
  t: Tr
): string {
  if (!sensor) return t('sensors.summary.sensor.none')
  const name = sensor.name
  const { state } = displayOf(sensor, now, thresholds)
  if (state === 'offline') {
    return sensor.last_seen_at
      ? t('sensors.summary.sensor.offline', undefined, {
          name,
          age: ageWords(sensor.last_seen_at, now),
        })
      : t('sensors.summary.sensor.never', undefined, { name })
  }
  if (state === 'paused' || state === 'connecting') {
    return t(`sensors.summary.sensor.${state}`, undefined, { name })
  }
  // Nothing wrong with it, yet it may not scan: its access allows no scan.
  if (state === 'working' && sensor.can_scan === false) {
    return t('sensors.summary.sensor.cannot', undefined, { name })
  }
  return t('sensors.summary.sensor.attention', undefined, { name })
}

interface SensorSummaryProps {
  summary: ListSummary
  /** How many scan zones the organization has. */
  zones: number
  now: number
  thresholds?: FleetThresholds
  onOpenSensor: (sensor: Sensor) => void
  /** Left out for someone who may not read scan zones. */
  onOpenZones?: () => void
  onShowAttention: () => void
}

/**
 * The one sentence above the list: all is well, or what cannot be scanned and
 * one way to fix it (docs/specs/sensors-page.md). The page draws no other
 * notice, and counts only what someone has to act on.
 */
export function SensorSummary({
  summary,
  zones,
  now,
  thresholds,
  onOpenSensor,
  onOpenZones,
  onShowAttention,
}: SensorSummaryProps) {
  const { t } = useTranslation()
  if (summary.kind === 'none') return null

  let head: string
  let rest: string[] = []
  let action: { label: string; run: () => void } | null = null
  const more = (count: number) =>
    count > 0 ? [t('sensors.summary.more', undefined, { count })] : []

  if (summary.kind === 'all_good') {
    const parts = (
      [
        ['working', summary.working],
        ['zones', summary.zones],
        ['paused', summary.paused],
        ['connecting', summary.connecting],
      ] as const
    )
      .filter(([, count]) => count > 0)
      .map(([key, count]) => t(`sensors.summary.${key}`, undefined, { count }))
    head = t('sensors.summary.allGood')
    rest = parts.length ? [`${parts.join(', ')}.`] : []
  } else if (summary.kind === 'zone_down') {
    const [zone, ...others] = summary.zones
    head = others.length
      ? t('sensors.summary.zoneDown.more', undefined, { zone, count: others.length })
      : t('sensors.summary.zoneDown.one', undefined, { zone })
    rest = [sensorSentence(summary.sensor, now, thresholds, t), ...more(summary.others)]
    const sensor = summary.sensor
    if (sensor) {
      action = {
        label: t('sensors.summary.fix', undefined, { name: sensor.name }),
        run: () => onOpenSensor(sensor),
      }
    } else if (onOpenZones) {
      action = { label: t('sensors.summary.openZones'), run: onOpenZones }
    }
  } else if (summary.kind === 'offline') {
    const [only] = summary.offline
    const one = summary.offline.length === 1
    head = one
      ? sensorSentence(only, now, thresholds, t)
      : t('sensors.summary.offlineMany', undefined, {
          count: summary.offline.length,
          total: summary.total,
        })
    rest = [...(zones > 0 ? [t('sensors.summary.zonesHold')] : []), ...more(summary.attention)]
    action =
      one && summary.attention === 0
        ? {
            label: t('sensors.summary.fix', undefined, { name: only.name }),
            run: () => onOpenSensor(only),
          }
        : { label: t('sensors.summary.show'), run: onShowAttention }
  } else {
    head = t('sensors.summary.attention', undefined, { count: summary.count })
    action = { label: t('sensors.summary.show'), run: onShowAttention }
  }

  const Icon =
    summary.kind === 'all_good'
      ? CheckCircle2
      : summary.kind === 'zone_down'
        ? AlertCircle
        : AlertTriangle

  return (
    <Alert
      variant={summary.kind === 'zone_down' ? 'destructive' : 'default'}
      data-slot="sensor-summary"
      data-kind={summary.kind}
    >
      <Icon
        aria-hidden
        className={cn(
          summary.kind === 'all_good' && '!text-success',
          (summary.kind === 'offline' || summary.kind === 'attention') && '!text-warning'
        )}
      />
      <AlertDescription className="flex max-w-none flex-wrap items-center justify-between gap-x-4 gap-y-2 space-y-0">
        <p className="max-w-(--line-max)">
          <strong className="font-medium">{head}</strong>
          {rest.length > 0 && ` ${rest.join(' ')}`}
        </p>
        {action && (
          <Button variant="outline" size="sm" onClick={action.run}>
            {action.label}
          </Button>
        )}
      </AlertDescription>
    </Alert>
  )
}
