'use client'

import { useTranslation } from '@/context/i18n-provider'
import { TonePill, type PillTone } from '@/features/shared/components/tone-pill'
import { formatDateTime, formatTime } from '@/lib/app-locale'
import type { Sensor, SensorDisplayState } from '@/lib/api/sensor-types'
import { cn } from '@/lib/utils'

import { displayOf } from '../lib/display-state'
import type { ReleaseChannel } from '../lib/fleet'
import { ageWords, type Tr } from '../lib/format'
import { sensorFacts, sensorReason, VERSION_FACT_KEYS } from '../lib/sensor-facts'
import { stateDescription, stateLabel, type FleetThresholds } from '../lib/sensor-state'
import { sensorStateDetail } from './sensor-state-badge'

const TONES: Record<SensorDisplayState, PillTone> = {
  working: 'success',
  needs_attention: 'warning',
  offline: 'destructive',
  paused: 'muted',
  connecting: 'muted',
  removed: 'muted',
}

export interface StatusContext {
  now: number
  thresholds?: FleetThresholds
  channel: ReleaseChannel
}

/** A reason code in words; null when this page has no words for it. */
function reasonWords(sensor: Sensor, code: string, t: Tr): string | null {
  const pending = sensor.outbox?.pending_count ?? 0
  if (code === 'version_unsupported' && pending > 0) {
    return t('sensors.reason.version_unsupported.waiting', undefined, { count: pending })
  }
  const text = t(`sensors.reason.${code}`, '-')
  return text === '-' ? null : text
}

/** "For 2 days", or the time of day for something from today. */
function offlineSince(iso: string, now: number, t: Tr): string {
  const at = new Date(iso)
  if (at.toDateString() === new Date(now).toDateString()) {
    return t('sensors.status.sinceToday', 'Since {time} today', { time: formatTime(at) })
  }
  return t('sensors.status.since', 'For {age}', { age: ageWords(iso, now) })
}

interface StatusLine {
  text: string
  /** The full date and time behind "for 2 days". */
  hover?: string
  /** Set only against an older API, which keeps the coloured facts it had. */
  tone?: 'warning' | 'destructive'
  slot: 'sensor-reason' | 'sensor-state-detail'
}

/**
 * The words of one sensor's status: a label and at most one line under it.
 * The API decides the display state and the reason; against an older API the
 * exact state and the facts the page already had take their place.
 */
export function sensorStatus(sensor: Sensor, { now, thresholds, channel }: StatusContext, t: Tr) {
  const display = displayOf(sensor, now, thresholds)
  const tone = TONES[display.state]
  let line: StatusLine | null = null

  if (display.computed) {
    const words = display.reason
      ? (reasonWords(sensor, display.reason, t) ??
        sensor.health_reasons?.find((r) => r.code === display.reason)?.message ??
        null)
      : null
    if (words) line = { text: words, slot: 'sensor-reason' }
    else if (display.state === 'paused' && sensor.paused_at) {
      line = {
        text: sensor.paused_until
          ? t('sensors.status.pausedUntil', 'Until {time}', {
              time: formatDateTime(new Date(sensor.paused_until)),
            })
          : t('sensors.status.pausedOpen', 'Until resumed'),
        slot: 'sensor-state-detail',
      }
    } else if (display.state === 'offline' && sensor.last_seen_at) {
      line = {
        text: offlineSince(sensor.last_seen_at, now, t),
        hover: formatDateTime(new Date(sensor.last_seen_at)),
        slot: 'sensor-state-detail',
      }
    }
  } else {
    const fact = sensorReason(
      sensorFacts(sensor, { now, thresholds, channel }, t),
      VERSION_FACT_KEYS
    )
    const detail = sensorStateDetail(sensor, now, thresholds, t)
    if (fact) {
      line = {
        text: fact.text,
        tone: fact.tone === 'destructive' ? 'destructive' : 'warning',
        slot: 'sensor-reason',
      }
    } else if (detail && display.state !== 'working') {
      line = { text: detail, slot: 'sensor-state-detail' }
    }
  }

  return {
    display,
    tone,
    line,
    label: display.computed ? t(`sensors.display.${display.state}`) : stateLabel(display.exact, t),
  }
}

/** Everything the API said, for the hover text of a status. */
export function statusHover(sensor: Sensor, line: StatusLine | null): string | undefined {
  const messages = (sensor.health_reasons ?? []).map((r) => r.message)
  const all = messages.length ? messages : line ? [line.hover ?? line.text] : []
  return all.join('\n') || undefined
}

/** The status pill: the same words in the list and on a phone card. */
export function SensorStatusPill({ sensor, ...ctx }: { sensor: Sensor } & StatusContext) {
  const { t } = useTranslation()
  const { display, tone, label } = sensorStatus(sensor, ctx, t)
  return (
    <TonePill
      tone={tone}
      label={label}
      title={stateDescription(display.exact, t)}
      state={display.state}
    />
  )
}

/** The one line under the pill, whole: it wraps and is never cut. */
export function SensorStatusLine({
  sensor,
  className,
  ...ctx
}: { sensor: Sensor; className?: string } & StatusContext) {
  const { t } = useTranslation()
  const { line } = sensorStatus(sensor, ctx, t)
  if (!line) return null
  return (
    <span
      data-slot={line.slot}
      title={line.hover}
      className={cn(
        'block whitespace-normal break-words',
        className,
        // Last: the caller's colour must not replace the tone.
        line.tone === 'destructive' && 'text-destructive',
        line.tone === 'warning' && 'text-warning'
      )}
    >
      {line.text}
    </span>
  )
}
