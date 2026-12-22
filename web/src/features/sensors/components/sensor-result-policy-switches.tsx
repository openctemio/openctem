'use client'

/**
 * What happens to results a sensor sends without a job (api RFC-040 §5.3):
 * hold them for review, or apply them with limits and log them; and whether
 * validation evidence without a job is kept as advisory. Saved at once and
 * audited. Reading needs sensors:read, changing sensors:write (the API checks
 * the same).
 */

import { useState } from 'react'
import { toast } from 'sonner'

import Link from '@/components/link'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Switch } from '@/components/ui/switch'
import { useTranslation } from '@/context/i18n-provider'
import { SettingsRow } from '@/features/shared'
import { getErrorMessage } from '@/lib/api/error-handler'
import {
  updateSensorResultPolicy,
  useSensorResultPolicy,
  type SensorResultPolicy,
} from '@/lib/api/sensor-result-hooks'
import { Permission, useHasPermission } from '@/lib/permissions'

const HOLD_ID = 'sensor-results-hold'
const ADVISORY_ID = 'sensor-results-advisory'

export function SensorResultPolicySwitches() {
  const { t } = useTranslation()
  const canRead = useHasPermission(Permission.SensorsRead)
  const canWrite = useHasPermission(Permission.SensorsWrite)
  const { data, mutate, isLoading } = useSensorResultPolicy(canRead)
  const [saving, setSaving] = useState(false)
  // Applying results without a job widens what a sensor can change: ask first.
  const [askLoosen, setAskLoosen] = useState(false)

  if (!canRead) return null
  const hold = data?.mode === 'quarantine'
  const disabled = !data || isLoading || saving || !canWrite

  const save = async (next: Pick<SensorResultPolicy, 'mode' | 'allow_advisory_evidence'>) => {
    setSaving(true)
    try {
      const res = await updateSensorResultPolicy(next)
      await mutate(res, { revalidate: false })
      toast.success(t('sensors.resultPolicy.saved'))
    } catch (err) {
      toast.error(getErrorMessage(err, t('sensors.resultPolicy.error')))
    } finally {
      setSaving(false)
    }
  }

  const advisory = data?.allow_advisory_evidence ?? false
  return (
    <div data-testid="sensor-result-policy">
      <SettingsRow
        label={<label htmlFor={HOLD_ID}>{t('sensors.resultPolicy.hold')}</label>}
        hintId={`${HOLD_ID}-desc`}
        hint={
          <>
            {t('sensors.resultPolicy.holdHint')}{' '}
            {canWrite && (
              <Link href="/sensors?tab=held" className="underline underline-offset-2">
                {t('sensors.resultPolicy.review')}
              </Link>
            )}
          </>
        }
      >
        <Switch
          id={HOLD_ID}
          aria-describedby={`${HOLD_ID}-desc`}
          checked={hold}
          onCheckedChange={(on) =>
            on
              ? void save({ mode: 'quarantine', allow_advisory_evidence: advisory })
              : setAskLoosen(true)
          }
          disabled={disabled}
        />
      </SettingsRow>
      <SettingsRow
        label={<label htmlFor={ADVISORY_ID}>{t('sensors.resultPolicy.advisory')}</label>}
        hintId={`${ADVISORY_ID}-desc`}
        hint={t('sensors.resultPolicy.advisoryHint')}
      >
        <Switch
          id={ADVISORY_ID}
          aria-describedby={`${ADVISORY_ID}-desc`}
          checked={advisory}
          onCheckedChange={(on) =>
            void save({ mode: data?.mode ?? 'warn', allow_advisory_evidence: on })
          }
          disabled={disabled}
        />
      </SettingsRow>
      <ConfirmDialog
        open={askLoosen}
        onOpenChange={setAskLoosen}
        destructive
        title={t('sensors.resultPolicy.loosenTitle')}
        desc={t('sensors.resultPolicy.loosenDesc')}
        confirmText={t('sensors.resultPolicy.loosenConfirm')}
        handleConfirm={async () => {
          setAskLoosen(false)
          await save({ mode: 'warn', allow_advisory_evidence: advisory })
        }}
      />
    </div>
  )
}
