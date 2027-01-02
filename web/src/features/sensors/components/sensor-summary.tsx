'use client'

import { AlertCircle, AlertTriangle, CheckCircle2 } from 'lucide-react'

import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import type { Sensor } from '@/lib/api/sensor-types'
import { cn } from '@/lib/utils'

import { displayOf, type ListSummary } from '../lib/display-state'
import { ageWords, type Tr } from '../lib/format'
import { formatDateTime } from '@/lib/app-locale'
import type { FleetThresholds } from '../lib/sensor-state'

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
  if (state === 'paused' && sensor.paused_until) {
    return t('sensors.summary.sensor.pausedUntil', undefined, {
      name,
      when: formatDateTime(new Date(sensor.paused_until)),
    })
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
  /** Someone who may change sensors is offered to fix one, others to open it. */
  canWrite: boolean
  onOpenSensor: (sensor: Sensor) => void
  /** Left out for someone who may not read scan zones. */
  onOpenZones?: () => void
  onShowAttention: () => void
  /** Ends a sensor's pause, for someone who may change sensors. */
  onResume?: (sensor: Sensor) => void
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
  canWrite,
  onOpenSensor,
  onOpenZones,
  onShowAttention,
  onResume,
}: SensorSummaryProps) {
  const { t } = useTranslation()
  if (summary.kind === 'none') return null

  let head: string
  let rest: string[] = []
  let action: { label: string; run: () => void } | null = null
  // Each state by its own word, as the list's filter counts them; no zeros.
  const alsoWrong = (offline: number, attention: number, named?: Sensor | null) => {
    const another = named && displayOf(named, now, thresholds).state === 'offline'
    const parts = (
      [
        [another ? 'lostOthers' : 'lost', offline],
        ['more', attention],
      ] as const
    )
      .filter(([, count]) => count > 0)
      .map(([key, count]) => t(`sensors.summary.${key}`, undefined, { count }))
    return parts.length ? [`${parts.join(', ')}.`] : []
  }
  // A paused sensor needs no repair: it is resumed.
  const fix = (sensor: Sensor) =>
    canWrite && onResume && sensor.paused_at
      ? {
          label: t('sensors.summary.resume', undefined, { name: sensor.name }),
          run: () => onResume(sensor),
        }
      : {
          label: t(canWrite ? 'sensors.summary.fix' : 'sensors.summary.open', undefined, {
            name: sensor.name,
          }),
          run: () => onOpenSensor(sensor),
        }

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
    rest = [
      sensorSentence(summary.sensor, now, thresholds, t),
      ...alsoWrong(summary.offline, summary.attention, summary.sensor),
    ]
    if (summary.sensor) {
      action = fix(summary.sensor)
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
    rest = [
      ...(zones > 0 ? [t('sensors.summary.zonesHold')] : []),
      ...alsoWrong(0, summary.attention),
    ]
    action =
      one && summary.attention === 0
        ? fix(only)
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
      <AlertDescription className="flex max-w-none flex-wrap items-start justify-between gap-x-4 gap-y-2 space-y-0">
        <p className="max-w-(--line-max)">
          <strong className="font-medium">{head}</strong>
          {rest.length > 0 && ` ${rest.join(' ')}`}
        </p>
        {action && (
          // The text stays on the icon's line; the taller button hangs around it.
          // It names a sensor, so a long name wraps inside it.
          <span className="flex max-w-full min-w-0 sm:-my-1.5">
            <Button
              variant="outline"
              size="sm"
              className="h-auto min-h-8 max-w-full shrink text-start break-words whitespace-normal"
              onClick={action.run}
            >
              {action.label}
            </Button>
          </span>
        )}
      </AlertDescription>
    </Alert>
  )
}
