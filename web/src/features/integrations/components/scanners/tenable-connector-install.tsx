'use client'

/**
 * Installing the Tenable.sc connector from the connect dialog: one command
 * with the platform address, a pairing code made here and the pinned image,
 * then the approval of the host that ran it. The code lives in component
 * state only.
 */

import { useEffect, useEffectEvent, useState } from 'react'
import { RefreshCw } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import type { SensorTemplates } from '@/features/sensors/components/sensor-install-snippets'
import { PairingRefusalNotice } from '@/features/sensors/components/sensor-onboarding-panel'
import { PairingReview } from '@/features/sensors/components/sensor-pairing-steps'
import { CopyButton } from '@/features/mcp-oauth/components/snippet-block'
import { onboardingStage } from '@/features/sensors/lib/onboarding'
import {
  formatCountdown,
  formatPairingCode,
  pairingErrorMessage,
  secondsUntil,
} from '@/features/sensors/lib/pairing'
import { CodeBlock } from '@/features/shared/components/code-block'
import { FieldError } from '@/features/shared/components/forms/field-error'
import { useNow } from '@/hooks/use-now'
import {
  createPairingExpectation,
  usePairingExpectation,
  useSensorInstallTemplates,
  type SensorPairingView,
} from '@/lib/api/sensor-pairing-hooks'
import { Permission, useHasPermission } from '@/lib/permissions'
import { cn } from '@/lib/utils'

/** The catalog id of the Tenable.sc connector among the sensor products. */
export const TENABLE_CONNECTOR_PRODUCT = 'openctemio-connector-tenable'

/** What the connector is paired as, whatever its host reports. */
const PRESET = { name: 'Tenable.sc', profile: 'scan-connector', integration: 'tenable_sc' }

function connectorRunCommand(v: { apiUrl: string; code: string; pin?: string; image: string }) {
  return [
    'docker run -d --name connector-tenable --restart unless-stopped \\',
    '  --read-only --cap-drop ALL --security-opt no-new-privileges:true \\',
    `  -e SENSOR_API_URL=${v.apiUrl} -e SENSOR_PAIRING_CODE=${v.code} \\`,
    ...(v.pin ? [`  -e SENSOR_CA_SHA256=${v.pin} \\`] : []),
    '  -v connector-tenable-data:/var/lib/openctem \\',
    '  -v /etc/openctem/connectors:/etc/openctem/connectors:ro \\',
    '  -v /run/secrets/tenable-sc:/run/secrets/tenable-sc:ro \\',
    `  ${v.image}`,
  ].join('\n')
}

interface TenableConnectorInstallProps {
  /** The pinned connector image; empty when the platform does not list one. */
  image?: string
  /** The host that ran the command is approved: this is its sensor. */
  onSensorJoined: (sensorId: string) => void
}

export function TenableConnectorInstall({ image, onSensorJoined }: TenableConnectorInstallProps) {
  const { t } = useTranslation()
  const canPair = useHasPermission(Permission.SensorsPair)

  return (
    <div className="space-y-3 rounded-lg border p-3" data-testid="tsc-install">
      <p className="text-xs font-medium">
        {t('tenableSc.dialog.installTitle', 'No connector yet? Run it next to Tenable.sc')}
      </p>
      {canPair ? (
        <InstallCommand image={image} onSensorJoined={onSensorJoined} />
      ) : (
        <p className="text-muted-foreground text-xs">
          {t(
            'tenableSc.dialog.installNoPermission',
            'You cannot add a sensor yet. Ask someone who manages sensors to get the command.'
          )}
        </p>
      )}
      <p className="text-muted-foreground text-xs">
        {t(
          'tenableSc.dialog.installDocs',
          'Config keys, the least-privilege Tenable.sc user and image verification: github.com/openctemio/connector-tenable.'
        )}
      </p>
    </div>
  )
}

function InstallCommand({ image, onSensorJoined }: TenableConnectorInstallProps) {
  const { t } = useTranslation()
  // No code in this read: it only gives the address and the CA of this platform.
  const { data: templates, error: templatesError } = useSensorInstallTemplates<SensorTemplates>(
    null,
    true
  )
  const [created, setCreated] = useState<SensorPairingView | null>(null)
  const [approved, setApproved] = useState<SensorPairingView | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const {
    data: polled,
    error: pollError,
    isValidating: checking,
    mutate: checkNow,
  } = usePairingExpectation(approved ? null : (created?.id ?? null))
  const view = polled ?? created
  const now = useNow(1000)
  // Approved here, or by someone else on the activation page.
  const paired = view?.status === 'approved' || view?.status === 'completed'
  const sensorId = approved?.sensor_id ?? (paired ? view?.sensor_id : undefined) ?? null
  const stage = onboardingStage(view, { approvedSensorId: sensorId, sensorSeen: false, now })

  const joined = useEffectEvent((id: string) => onSensorJoined(id))
  useEffect(() => {
    if (sensorId) joined(sensorId)
  }, [sensorId])

  const create = async () => {
    setError(null)
    setBusy(true)
    setApproved(null)
    try {
      setCreated(
        await createPairingExpectation({
          name: PRESET.name,
          grant_profile: `${PRESET.profile}:${PRESET.integration}`,
        })
      )
    } catch (err) {
      setError(pairingErrorMessage(err, t('sensors.pair.err.create'), t))
    } finally {
      setBusy(false)
    }
  }

  if (!templates) {
    return templatesError ? (
      <FieldError id="tsc-install-templates" error={t('sensors.onboard.commandsFailed')} />
    ) : null
  }

  // A publicly trusted platform has no CA to pin; a private one must have it.
  const missing = [
    !templates.api_url && t('tenableSc.dialog.installMissingAddress', 'the platform address'),
    !image && t('tenableSc.dialog.installMissingVersion', 'the connector version'),
    templates.platform_ca &&
      !templates.platform_ca.pin &&
      t('tenableSc.dialog.installMissingCA', 'the CA fingerprint'),
  ].filter(Boolean)
  if (missing.length > 0 || !templates.api_url || !image) {
    return (
      <FieldError
        id="tsc-install-missing"
        error={t('tenableSc.dialog.installMissing', 'Cannot build the command, missing: {what}.', {
          what: missing.join(', '),
        })}
      />
    )
  }

  if (sensorId) {
    return (
      <p role="status" className="text-xs">
        {t('tenableSc.dialog.installApproved', 'The connector is approved and selected above.')}
      </p>
    )
  }

  if (stage === 'compare' && view) {
    return (
      <PairingReview
        view={view}
        preset={PRESET}
        onApproved={setApproved}
        onDone={() => setCreated(null)}
        onNewCode={() => void create()}
      />
    )
  }

  const ended = stage === 'ended'
  const line =
    created && !ended
      ? connectorRunCommand({
          apiUrl: templates.api_url,
          code: formatPairingCode(created.code ?? ''),
          pin: templates.platform_ca?.pin,
          image,
        })
      : ''
  return (
    <div className="space-y-3">
      <p className="text-muted-foreground text-xs">
        {t(
          'tenableSc.dialog.installHint',
          'Run it where Tenable.sc is reachable, then approve it here.'
        )}
      </p>
      <FieldError id="tsc-install-create" error={error} />
      {!created ? (
        <Button type="button" variant="outline" onClick={() => void create()} disabled={busy}>
          {t('tenableSc.dialog.installGet', 'Get command')}
        </Button>
      ) : ended ? (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <span role="alert" className="text-xs">
            {view?.status === 'denied'
              ? t('sensors.onboard.code.closed')
              : t('sensors.onboard.code.ended')}
          </span>
          <Button type="button" variant="outline" onClick={() => void create()} disabled={busy}>
            {t('tenableSc.dialog.installNewCode', 'Get new code')}
          </Button>
        </div>
      ) : (
        <>
          <div data-testid="tsc-install-command">
            <CodeBlock wrap className="bg-muted rounded p-2">
              {line}
            </CodeBlock>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="text-muted-foreground text-xs tabular-nums">
              {t('sensors.onboard.code.expiresIn', undefined, {
                time: formatCountdown(secondsUntil(view?.expires_at, now)),
              })}
            </p>
            <CopyButton value={line} label={t('tenableSc.dialog.commandLabel', 'Command')} />
          </div>
          {view && <PairingRefusalNotice view={view} />}
          <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
            <span
              role={pollError ? 'alert' : undefined}
              aria-live="polite"
              className={cn(pollError ? 'text-destructive' : 'text-muted-foreground')}
            >
              {pollError
                ? pairingErrorMessage(pollError, t('sensors.onboard.code.pollFailed'), t)
                : t('sensors.onboard.code.waiting')}
            </span>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void checkNow()}
              disabled={checking}
              aria-busy={checking}
            >
              <RefreshCw className={cn('h-4 w-4', checking && 'animate-spin')} />
              {t('sensors.onboard.code.checkNow')}
            </Button>
          </div>
        </>
      )}
    </div>
  )
}
