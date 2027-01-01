'use client'

import { useState } from 'react'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import { useTranslation } from '@/context/i18n-provider'
import { formatDate } from '@/lib/app-locale'
import { ApiClientError, getErrorMessage } from '@/lib/api/error-handler'
import { toDisplayText } from '@/lib/untrusted-text'

import {
  AI_ERR_CONNECTION_CHANGED,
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
  connection: current,
  canEdit,
  canStop = canEdit,
  onSaved,
  onChanged,
}: {
  connection?: AIMaskingConnection
  canEdit: boolean
  /** May turn it off, also when turning it on is for others. */
  canStop?: boolean
  onSaved: (next: AIMaskingPolicy) => void
  /** The connection is not the one shown any more: read it again. */
  onChanged: () => void
}) {
  const { t } = useTranslation()
  // The question keeps the connection it was asked about, also when the page
  // reads a newer one meanwhile: the person answers for what they were shown.
  const [question, setQuestion] = useState<{
    choice: AIRealChoice
    connection: AIMaskingConnection
  } | null>(null)
  const asking = question?.choice ?? null
  const connection = question?.connection ?? current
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
      if (err instanceof ApiClientError && err.code === AI_ERR_CONNECTION_CHANGED) {
        toast.error(
          t('settings.ai.masking.real.changed', 'The connection has changed. Look at it again.')
        )
        onChanged()
      } else {
        toast.error(getErrorMessage(err))
      }
    } finally {
      setSaving(false)
    }
  }
  const change = (choice: AIRealChoice, on: boolean) => {
    if (on) {
      setControl(false)
      setQuestion({ choice, connection })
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
    setQuestion(null)
  }

  const row = (choice: AIRealChoice, checked: boolean, label: string, desc: string) => (
    <div className="flex items-start gap-3 p-3">
      <Switch
        id={`ai-real-${choice}`}
        checked={checked}
        disabled={!(checked ? canStop : canEdit) || saving}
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
          connection.real_data
            ? t(
                'settings.ai.masking.real.dataDesc',
                'Names, addresses, people and code go unmasked to {address}.',
                { address }
              )
            : t(
                'settings.ai.masking.real.dataOffDesc',
                'Masked now; when on, names, addresses, people and code go unmasked to {address}.',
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
              'Also sends passwords and keys in a title or description, never those in code.'
            )
          )}
      </div>
      <ConfirmDialog
        open={asking !== null}
        onOpenChange={(open) => !open && setQuestion(null)}
        title={
          asking === 'secrets'
            ? t('settings.ai.masking.real.confirmSecrets', 'Send secret values too?')
            : t('settings.ai.masking.real.confirmData', 'Send real data?')
        }
        desc={
          asking === 'secrets'
            ? t(
                'settings.ai.masking.real.confirmSecretsDesc',
                'Passwords, keys and tokens in titles and descriptions go to {address}, those in code or scanner data to no model.',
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
