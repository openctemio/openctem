'use client'

/**
 * Add sensor with one command (server docs/architecture/sensor-pairing.md,
 * "The short command"). The person copies one line, runs it on the host and
 * enters the code the host shows; nothing is asked before that and no code
 * is made by opening this. The line names the organization and holds no
 * secret, so it can be used for any number of hosts.
 *
 * Shown when the sensor release the platform installs reads a join value;
 * otherwise SensorOnboardingPanel keeps the flow with a console-made code.
 */

import { useId, useState } from 'react'
import { ChevronDown } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { OptionCards } from '@/components/ui/option-cards'
import { useTranslation } from '@/context/i18n-provider'
import type { SensorPairingView } from '@/lib/api/sensor-pairing-hooks'
import type { Sensor } from '@/lib/api/sensor-types'
import { cn } from '@/lib/utils'

import { ONBOARDING_PLATFORMS, type OnboardingPlatform } from '../lib/onboarding'
import { InstallResult } from './sensor-install-result'
import { Snippet, type SensorTemplates } from './sensor-install-snippets'
import { EnterCodePanel } from './sensor-pairing-steps'

/** The short line, or the full steps of one way to run a sensor. */
type InstallWay = 'short' | OnboardingPlatform

export function SensorShortInstall({
  templates,
  canInstallWithKey,
  onInstallWithKey,
  onOpenSensor,
  onDone,
  className,
}: {
  templates: SensorTemplates
  canInstallWithKey?: boolean
  onInstallWithKey?: () => void
  onOpenSensor?: (sensor: Sensor) => void
  onDone?: () => void
  className?: string
}) {
  const { t } = useTranslation()
  const ids = { ways: useId() }
  // Without a short line (the organization turned it off) every step shows.
  const [way, setWay] = useState<InstallWay>(templates.command ? 'short' : 'docker')
  const [reviewing, setReviewing] = useState(false)
  const [approved, setApproved] = useState<SensorPairingView | null>(null)

  if (approved?.sensor_id) {
    return (
      <div className={cn('space-y-4', className)} data-testid="sensor-onboarding">
        <InstallResult sensorId={approved.sensor_id} onOpenSensor={onOpenSensor} onDone={onDone} />
      </div>
    )
  }

  const option = ONBOARDING_PLATFORMS.find((p) => p.key === way)
  const text = option ? (templates[option.field] ?? '') : (templates.command ?? '')

  return (
    <div className={cn('space-y-6', className)} data-testid="sensor-onboarding">
      {!reviewing && (
        <section className="space-y-3" aria-label={t('sensors.short.run')}>
          <h3 className="text-sm font-semibold">{t('sensors.short.run')}</h3>
          <Snippet
            text={text}
            label={option ? t(option.labelKey) : t('sensors.short.command')}
            file={option?.file}
          />
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm">
            {templates.command && (
              <Button
                variant="link"
                className="h-auto p-0"
                onClick={() => setWay(way === 'short' ? 'docker' : 'short')}
              >
                {way === 'short' ? t('sensors.short.everyStep') : t('sensors.short.oneLine')}
              </Button>
            )}
          </div>
          {way === 'short' && (
            <Fold title={t('sensors.short.what.title')}>
              <p className="font-medium">{t('sensors.short.what.host')}</p>
              <ul className="list-disc space-y-1 ps-5 text-muted-foreground">
                <li>{t('sensors.short.what.check')}</li>
                <li>{t('sensors.short.what.container')}</li>
                <li>{t('sensors.short.what.outbound')}</li>
                <li>{t('sensors.short.what.secret')}</li>
              </ul>
            </Fold>
          )}
          <Fold title={t('sensors.short.other')}>
            <OptionCards
              value={way === 'short' ? 'docker' : way}
              onChange={(v: OnboardingPlatform) => setWay(v)}
              labelledBy={ids.ways}
              className="grid-cols-2 sm:grid-cols-3"
              options={ONBOARDING_PLATFORMS.map((p) => ({ key: p.key, label: t(p.labelKey) }))}
            />
            <span id={ids.ways} className="sr-only">
              {t('sensors.short.other')}
            </span>
            {canInstallWithKey && onInstallWithKey && (
              <Button variant="link" className="h-auto p-0" onClick={onInstallWithKey}>
                {t('sensors.short.withKey')}
              </Button>
            )}
          </Fold>
        </section>
      )}

      <section
        className={cn('space-y-3', !reviewing && 'border-t pt-5')}
        aria-label={t('sensors.short.enter')}
      >
        {!reviewing && <h3 className="text-sm font-semibold">{t('sensors.short.enter')}</h3>}
        <EnterCodePanel
          inDialog
          onFound={setReviewing}
          onApproved={setApproved}
          onClose={() => onDone?.()}
        />
      </section>
    </div>
  )
}

function Fold({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <Collapsible className="rounded-lg border">
      <CollapsibleTrigger className="flex min-h-11 w-full items-center justify-between gap-2 px-3 py-2 text-start text-sm font-medium">
        {title}
        <ChevronDown className="h-4 w-4 shrink-0" aria-hidden />
      </CollapsibleTrigger>
      <CollapsibleContent className="space-y-3 border-t p-3 text-sm">{children}</CollapsibleContent>
    </Collapsible>
  )
}
