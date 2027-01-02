'use client'

/**
 * What the sensor drawer opens with, by state: one sentence above the tabs,
 * and for a broken sensor the thing to do about it.
 */

import { useState } from 'react'
import { AlertTriangle, CheckCircle2, CircleAlert, Clock, PauseCircle, Send } from 'lucide-react'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { GuidedStep, GuidedSteps } from '@/features/shared/components/guided-step'
import { useTranslation } from '@/context/i18n-provider'
import { formatDateTime, formatTime } from '@/lib/app-locale'
import { copyToClipboard } from '@/lib/clipboard'
import type { ScanZone } from '@/lib/api/scan-zone-types'
import { useSensorCommands } from '@/lib/api/sensor-hooks'
import type { Sensor } from '@/lib/api/sensor-types'
import { Permission, useHasPermission } from '@/lib/permissions'
import { cn } from '@/lib/utils'

import { displayOf, type SensorDisplay } from '../lib/display-state'
import { ageWords, agoShort, type Tr } from '../lib/format'
import { canTakeJobs, isOneShotSensor, type FleetThresholds } from '../lib/sensor-state'
import { Snippet } from './sensor-install-snippets'

/** The commands for a host. Constants: nothing a sensor sent goes into them. */
export const START_COMMAND = 'docker start openctem-sensor'
export const LOGS_COMMAND = 'docker logs --tail 50 openctem-sensor'

type ZoneRef = Pick<ScanZone, 'id' | 'name' | 'sensor_ids'>

/** Two hosts hold this sensor's key: the platform gives it no work. */
export function isCloned(sensor: Sensor): boolean {
  return (
    !!sensor.identity_cloned_at ||
    sensor.top_reason === 'identity_cloned' ||
    !!sensor.health_reasons?.some((r) => r.code === 'identity_cloned')
  )
}

/** Who scans this sensor's zones while it cannot; '' when the zones say nothing. */
export function zoneCover(
  sensor: Sensor,
  zones: ZoneRef[],
  fleet: Sensor[],
  now: number,
  thresholds: FleetThresholds | undefined,
  t: Tr
): string {
  const mine = zones.filter((z) => z.sensor_ids.includes(sensor.id))
  if (mine.length === 0 || fleet.length === 0) return ''
  const others = mine.map((z) =>
    fleet.filter(
      (s) =>
        s.id !== sensor.id &&
        z.sensor_ids.includes(s.id) &&
        (s.can_scan ?? canTakeJobs(s, now, thresholds))
    )
  )
  if (others.some((o) => o.length === 0)) return t('sensors.drawer.banner.nobody')
  const names = [...new Set(others.flat().map((s) => s.name))].sort((a, b) => a.localeCompare(b))
  return t('sensors.drawer.banner.covered', undefined, {
    zone: mine.map((z) => z.name).join(', '),
    names: names.join(', '),
  })
}

interface BannerWords {
  tone: 'calm' | 'warning' | 'destructive' | 'muted'
  title: string
  text: string
  /** A pause: who and why, each on its own line. */
  by?: string
  reason?: string
}

function words(code: string, t: Tr): string | null {
  const said = t(`sensors.reason.${code}`, '-')
  return said === '-' ? null : said
}

function bannerWords(
  sensor: Sensor,
  display: SensorDisplay,
  {
    now,
    thresholds,
    zones,
    fleet,
    lastJobAt,
    problem,
  }: {
    now: number
    thresholds?: FleetThresholds
    zones: ZoneRef[]
    fleet: Sensor[]
    lastJobAt: string | null
    /** The worst problem the page found, for an API without a reason. */
    problem: { title: string; text: string } | null
  },
  t: Tr
): BannerWords {
  // The API sends paused_at only while the pause holds.
  const paused = !!sensor.paused_at && display.state !== 'removed'
  const pause = paused
    ? {
        title: sensor.paused_until
          ? t('sensors.drawer.banner.pausedUntil', undefined, {
              when: formatDateTime(sensor.paused_until),
            })
          : t('sensors.drawer.banner.paused'),
        by: sensor.paused_by_name
          ? t('sensors.detail.paused.by', undefined, { name: sensor.paused_by_name })
          : undefined,
        reason: sensor.pause_reason || undefined,
      }
    : null
  if (isCloned(sensor) && display.state !== 'removed') {
    return {
      tone: 'warning',
      title: t('sensors.drawer.banner.cloned'),
      text: pause?.title ?? '',
      by: pause?.by,
      reason: pause?.reason,
    }
  }
  const code = display.reason
  if (pause) {
    return { tone: 'muted', ...pause, text: t('sensors.drawer.banner.noNewJobs') }
  }
  switch (display.state) {
    case 'offline': {
      if (code === 'never_connected' || !sensor.last_seen_at) {
        return {
          tone: 'destructive',
          title: t('sensors.drawer.banner.neverConnected'),
          text: t('sensors.reason.never_connected.fix'),
        }
      }
      const seen = new Date(sensor.last_seen_at)
      const title =
        seen.toDateString() === new Date(now).toDateString()
          ? t('sensors.drawer.banner.offlineToday', undefined, { time: formatTime(seen) })
          : t('sensors.drawer.banner.offlineFor', undefined, {
              age: ageWords(sensor.last_seen_at, now),
            })
      return {
        tone: 'destructive',
        title,
        text: zoneCover(sensor, zones, fleet, now, thresholds, t),
      }
    }
    case 'needs_attention': {
      if (code === 'no_tools') {
        return {
          tone: 'warning',
          title: t('sensors.drawer.banner.noTools'),
          text: t('sensors.reason.no_tools.fix', ''),
        }
      }
      const said = code ? words(code, t) : null
      return {
        tone: 'warning',
        title: said
          ? t('sensors.drawer.banner.sentence', undefined, { words: said })
          : (problem?.title ?? t('sensors.display.needs_attention')),
        text: said ? t(`sensors.reason.${code}.fix`, '') : (problem?.text ?? ''),
      }
    }
    case 'paused':
      return {
        tone: 'muted',
        title: t('sensors.drawer.banner.paused'),
        text:
          code === 'paused_on_host'
            ? t('sensors.reason.paused_on_host.fix')
            : // Disabled before pausing existed: the sensor cannot connect at all.
              display.exact === 'disabled'
              ? t('sensors.drawer.banner.legacyOff')
              : t('sensors.drawer.banner.noNewJobs'),
      }
    case 'connecting':
      return { tone: 'muted', title: t('sensors.drawer.banner.connecting'), text: '' }
    case 'removed':
      return {
        tone: 'muted',
        title: t('sensors.drawer.banner.removed'),
        text: t('sensors.drawer.banner.keyDead'),
      }
    default: {
      const running = sensor.current_jobs ?? 0
      return {
        tone: 'calm',
        title: isOneShotSensor(sensor)
          ? t('sensors.drawer.banner.ci')
          : running > 0
            ? t('sensors.drawer.banner.running', undefined, { count: running })
            : t('sensors.drawer.banner.free'),
        text: lastJobAt
          ? t('sensors.drawer.banner.lastJob', undefined, { ago: agoShort(lastJobAt, now, t) })
          : '',
      }
    }
  }
}

const BANNER = {
  calm: { icon: CheckCircle2, box: 'bg-muted/40', mark: 'text-success' },
  // label-ok: the mark is the icon; the words keep the page's text colour
  warning: {
    icon: AlertTriangle,
    box: 'border-warning/40 bg-warning/10',
    mark: 'text-warning',
  },
  destructive: {
    icon: CircleAlert,
    box: 'border-destructive/40 bg-destructive/10',
    mark: 'text-destructive',
  },
  muted: { icon: PauseCircle, box: 'bg-muted/40', mark: 'text-muted-foreground' },
} as const

/** The one sentence above the tabs. */
export function SensorBanner({
  sensor,
  now,
  thresholds,
  zones,
  fleet,
  problem,
}: {
  sensor: Sensor
  now: number
  thresholds?: FleetThresholds
  zones: ZoneRef[]
  fleet: Sensor[]
  problem: { title: string; text: string } | null
}) {
  const { t } = useTranslation()
  const display = displayOf(sensor, now, thresholds)
  const canRead = useHasPermission(Permission.CommandsRead)
  const { data } = useSensorCommands(sensor.id, canRead && display.state === 'working')
  const lastJobAt =
    (canRead ? (data?.data ?? []) : [])
      .map((c) => c.completed_at)
      .filter((at): at is string => !!at)
      .sort()
      .at(-1) ?? null
  const said = bannerWords(
    sensor,
    display,
    { now, thresholds, zones, fleet, lastJobAt, problem },
    t
  )
  const look = BANNER[said.tone]
  const Icon = display.state === 'connecting' ? Clock : look.icon
  return (
    <div
      data-testid="sensor-banner"
      data-tone={said.tone}
      className={cn('flex gap-2.5 rounded-lg border px-3 py-2.5 text-sm', look.box)}
    >
      <Icon className={cn('mt-0.5 h-4 w-4 shrink-0', look.mark)} aria-hidden />
      <p className="min-w-0 break-words">
        <span className="font-medium">{said.title}</span>
        {said.text && <span className="text-muted-foreground"> {said.text}</span>}
        {said.by && <span className="block text-muted-foreground">{said.by}</span>}
        {said.reason && <span className="block text-muted-foreground">{said.reason}</span>}
      </p>
    </div>
  )
}

/** An offline sensor: what to do on its host, and a note for whoever holds it. */
export function OfflineFix({
  sensor,
  onPair,
  onInstall,
}: {
  sensor: Sensor
  /** Absent when this person may not pair it again. */
  onPair?: () => void
  onInstall: () => void
}) {
  const { t } = useTranslation()
  const address = sensor.ip_address ?? ''
  const title = address
    ? t('sensors.drawer.fix.titleOn', undefined, { address })
    : t('sensors.drawer.fix.title')
  const send = async () => {
    // The name a person gave, the address and the constant commands: no key.
    const note = [
      t('sensors.drawer.fix.note', undefined, { name: sensor.name }),
      ...(address ? [t('sensors.drawer.fix.noteHost', undefined, { address })] : []),
      START_COMMAND,
      LOGS_COMMAND,
    ].join('\n')
    if (await copyToClipboard(note)) toast.success(t('sensors.drawer.fix.noteCopied'))
    else toast.error(t('sensors.drawer.fix.noteFailed'))
  }
  const steps = [
    {
      key: 'start',
      title: t('sensors.drawer.fix.start'),
      body: <Snippet text={START_COMMAND} label={t('sensors.drawer.fix.start')} />,
    },
    {
      key: 'logs',
      title: t('sensors.drawer.fix.logs'),
      body: <Snippet text={LOGS_COMMAND} label={t('sensors.drawer.fix.logs')} />,
    },
    ...(onPair
      ? [
          {
            key: 'pair',
            title: t('sensors.drawer.fix.newHost'),
            body: (
              <Button type="button" variant="outline" size="sm" onClick={onPair}>
                {t('sensors.repair.menu')}
              </Button>
            ),
          },
        ]
      : []),
  ]
  return (
    <section className="space-y-3" aria-label={title} data-testid="sensor-offline-fix">
      <h3 className="text-sm font-semibold">{title}</h3>
      <GuidedSteps className="space-y-4">
        {steps.map((step, i) => (
          <GuidedStep
            key={step.key}
            as="li"
            n={i + 1}
            id={`sensor-fix-${step.key}`}
            title={step.title}
          >
            {step.body}
          </GuidedStep>
        ))}
      </GuidedSteps>
      <Button type="button" variant="link" size="sm" onClick={onInstall}>
        {t('sensors.drawer.fix.otherInstall')}
      </Button>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
        <Button type="button" variant="outline" size="sm" onClick={() => void send()}>
          <Send className="h-3.5 w-3.5" />
          {t('sensors.drawer.fix.send')}
        </Button>
        <p className="text-xs text-muted-foreground">{t('sensors.drawer.fix.changes')}</p>
      </div>
    </section>
  )
}

export type CloneAnswer = 'copied' | 'unknown'

/** Two hosts, one key: one question. */
export function CloneChoice({ onNext }: { onNext: (answer: CloneAnswer) => void }) {
  const { t } = useTranslation()
  const [answer, setAnswer] = useState<CloneAnswer | null>(null)
  const title = t('sensors.drawer.clone.title')
  return (
    <section className="space-y-3" aria-label={title} data-testid="sensor-clone-choice">
      <h3 className="text-sm font-semibold">{title}</h3>
      <RadioGroup
        aria-label={title}
        value={answer ?? ''}
        onValueChange={(v) => setAnswer(v as CloneAnswer)}
      >
        {(['copied', 'unknown'] as const).map((value) => (
          <Label
            key={value}
            htmlFor={`sensor-clone-${value}`}
            className="flex items-start gap-3 rounded-lg border p-3 font-normal"
          >
            <RadioGroupItem id={`sensor-clone-${value}`} value={value} />
            <span className="space-y-1">
              <span className="block font-medium">{t(`sensors.drawer.clone.${value}.title`)}</span>
              <span className="block text-muted-foreground">
                {t(`sensors.drawer.clone.${value}.text`)}
              </span>
            </span>
          </Label>
        ))}
      </RadioGroup>
      <Button type="button" size="sm" disabled={!answer} onClick={() => answer && onNext(answer)}>
        {t('sensors.drawer.clone.next')}
      </Button>
    </section>
  )
}
