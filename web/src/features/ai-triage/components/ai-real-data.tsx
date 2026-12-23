'use client'

import { useState } from 'react'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import { useTranslation } from '@/context/i18n-provider'
import { formatDate } from '@/lib/app-locale'
import { getErrorMessage } from '@/lib/api/error-handler'
import { toDisplayText } from '@/lib/untrusted-text'

import {
  allowRealData,
  stopRealData,
  type AIMaskingConnection,
  type AIMaskingPolicy,
  type AIRealChoice,
} from '../api/use-ai-masking'

/**
 * Real data for the organization's own AI model (API docs: specs/
 * ai-masking-per-connection.md): first names, addresses and code, then, as a
 * second choice, secret values. Turning one on names the address, needs the
 * person's word that the model is under their control, and a recent sign-in
 * (the shared API client asks); turning it off is one click. The same for the
 * platform's model while its administrator has marked it as internal (API docs:
 * specs/ai-internal-platform-model.md): then who runs it is named. Renders nothing
 * for a connection that can never have real data.
 */
export function AIRealData({
  connection,
  canEdit,
  onSaved,
}: {
  connection?: AIMaskingConnection
  canEdit: boolean
  onSaved: (next: AIMaskingPolicy) => void
}) {
  const { t } = useTranslation()
  const [asking, setAsking] = useState<AIRealChoice | null>(null)
  const [control, setControl] = useState(false)
  const [saving, setSaving] = useState(false)

  const ended = connection?.ended_at && (
    <p className="text-sm text-muted-foreground">
      {t(
        'settings.ai.masking.real.ended',
        "Real data is off: the platform's model changed on {date}.",
        { date: formatDate(connection.ended_at) }
      )}
    </p>
  )
  if (!connection?.may_have_real_data) return ended || null
  const platform = connection.id === 'platform'
  const name = toDisplayText(connection.run_by ?? '', 120)
  const address = platform
    ? t('settings.ai.masking.real.platformModel', "the platform's model, run by {name}", { name })
    : toDisplayText(connection.base_url ?? '', 512)

  const run = async (action: () => Promise<AIMaskingPolicy>, done: string) => {
    setSaving(true)
    try {
      onSaved(await action())
      toast.success(done)
    } catch (err) {
      toast.error(getErrorMessage(err))
    } finally {
      setSaving(false)
    }
  }
  const change = (choice: AIRealChoice, on: boolean) => {
    if (on) {
      setControl(false)
      setAsking(choice)
      return
    }
    void run(() => stopRealData(choice), t('settings.ai.masking.real.off', 'Masked again'))
  }
  const confirm = async () => {
    if (!asking) return
    await run(
      () => allowRealData(asking, connection),
      asking === 'data'
        ? t('settings.ai.masking.real.on', 'Real data on')
        : t('settings.ai.masking.real.secretsOn', 'Secret values on')
    )
    setAsking(null)
  }

  const row = (choice: AIRealChoice, checked: boolean, label: string, desc: string) => (
    <div className="flex items-start gap-3 p-3">
      <Switch
        id={`ai-real-${choice}`}
        checked={checked}
        disabled={!canEdit || saving}
        onCheckedChange={(on) => change(choice, on)}
        aria-describedby={`ai-real-${choice}-desc`}
      />
      <div className="min-w-0 flex-1 space-y-0.5">
        <Label htmlFor={`ai-real-${choice}`}>{label}</Label>
        <p
          id={`ai-real-${choice}-desc`}
          className="text-sm [overflow-wrap:anywhere] text-muted-foreground"
        >
          {desc}
        </p>
      </div>
    </div>
  )

  return (
    <div className="space-y-2">
      <p className="text-sm font-medium">
        {platform
          ? t('settings.ai.masking.real.platformTitle', "The platform's AI model")
          : t('settings.ai.masking.real.title', 'Your own AI model')}
      </p>
      {ended}
      <div className="divide-y rounded-md border">
        {row(
          'data',
          connection.real_data,
          t('settings.ai.masking.real.data', 'Send real data to this model'),
          t(
            'settings.ai.masking.real.dataDesc',
            'Names, addresses, people and code go to {address} as they are.',
            { address }
          )
        )}
        {connection.real_data &&
          row(
            'secrets',
            connection.real_secrets,
            t('settings.ai.masking.real.secrets', 'Secret values too'),
            t(
              'settings.ai.masking.real.secretsDesc',
              'Passwords, keys and tokens found in findings are sent as well. The platform removes them from every answer.'
            )
          )}
      </div>
      {connection.real_data && (
        <p className="text-sm text-muted-foreground">
          {platform
            ? t(
                'settings.ai.masking.real.platformOverrides',
                "Real data is on for the platform's model. The switches below do not apply to it."
              )
            : t(
                'settings.ai.masking.real.overrides',
                'Real data is on for your own model. The switches below do not apply to it.'
              )}
        </p>
      )}
      <ConfirmDialog
        open={asking !== null}
        onOpenChange={(open) => !open && setAsking(null)}
        title={
          asking === 'secrets'
            ? t('settings.ai.masking.real.confirmSecrets', 'Send secret values too?')
            : t('settings.ai.masking.real.confirmData', 'Send real data?')
        }
        desc={
          asking === 'secrets'
            ? t(
                'settings.ai.masking.real.confirmSecretsDesc',
                'Passwords, keys and tokens found in findings go to {address}.',
                { address }
              )
            : t(
                'settings.ai.masking.real.confirmDataDesc',
                'Real host names, addresses, people and code from findings go to {address}.',
                { address }
              )
        }
        confirmText={t('settings.ai.masking.real.allow', 'Send')}
        disabled={!control || saving}
        audited
        handleConfirm={confirm}
      >
        <div className="flex items-start gap-2">
          <Checkbox
            id="ai-real-control"
            checked={control}
            onCheckedChange={(v) => setControl(v === true)}
          />
          <Label htmlFor="ai-real-control" className="leading-snug font-normal">
            {platform
              ? t(
                  'settings.ai.masking.real.platformControl',
                  'We agree that {name} gets our data. It says that this model runs inside its network and passes nothing on',
                  { name }
                )
              : t(
                  'settings.ai.masking.real.control',
                  'This model runs under our control and passes nothing on'
                )}
          </Label>
        </div>
      </ConfirmDialog>
    </div>
  )
}
