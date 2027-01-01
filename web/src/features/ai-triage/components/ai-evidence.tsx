'use client'

import { useState } from 'react'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import { useTranslation } from '@/context/i18n-provider'
import { ApiClientError, getErrorMessage } from '@/lib/api/error-handler'
import { toDisplayText } from '@/lib/untrusted-text'

import {
  AI_ERR_CONNECTION_CHANGED,
  allowEvidence,
  stopEvidence,
  type AIMaskingConnection,
  type AIMaskingPolicy,
} from '../api/use-ai-masking'
import { PROVIDER_LABEL } from '../lib/provider-label'

/**
 * What scanners recorded for the AI connection in use (API docs:
 * specs/ai-evidence.md): requests, answers, output of tools and versions, without
 * login data. Off until an administrator turns it on and sees where it goes;
 * turning it off is one click. Renders nothing for a connection that never gets it.
 */
export function AIEvidence({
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
  // The person answers for the connection they were shown, also when the page
  // reads a newer one while the question is open.
  const [asked, setAsked] = useState<AIMaskingConnection | null>(null)
  const [saving, setSaving] = useState(false)
  const connection = asked ?? current
  if (!connection?.may_have_evidence) return null

  const provider = Object.entries(PROVIDER_LABEL).find(([id]) => id === connection.provider)?.[1]
  const address =
    connection.id === 'platform'
      ? t('settings.ai.evidence.platform', "the platform's model")
      : toDisplayText(connection.base_url || (provider ? t(...provider) : ''), 512)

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
  const allow = async () => {
    await run(() => allowEvidence(connection), t('settings.ai.evidence.on', 'Now sent to the AI'))
    setAsked(null)
  }

  return (
    <div className="rounded-md border">
      <div className="flex items-start gap-3 p-3">
        <Switch
          id="ai-evidence"
          checked={connection.evidence === true}
          disabled={!(connection.evidence ? canStop : canEdit) || saving}
          onCheckedChange={(on) =>
            on
              ? setAsked(connection)
              : void run(stopEvidence, t('settings.ai.evidence.off', 'No longer sent to the AI'))
          }
          aria-describedby="ai-evidence-desc"
        />
        <div className="min-w-0 flex-1 space-y-0.5">
          <Label htmlFor="ai-evidence">
            {t('settings.ai.evidence.label', 'Send what scanners recorded')}
          </Label>
          <p
            id="ai-evidence-desc"
            className="text-sm [overflow-wrap:anywhere] text-muted-foreground"
          >
            {connection.evidence
              ? t(
                  'settings.ai.evidence.onDesc',
                  'Requests, answers and tool output go to {address}, without login data.',
                  { address }
                )
              : t(
                  'settings.ai.evidence.offDesc',
                  'Without it, the AI cannot call a web or network finding a false positive.'
                )}
          </p>
        </div>
      </div>
      <ConfirmDialog
        open={asked !== null}
        onOpenChange={(open) => !open && setAsked(null)}
        title={t('settings.ai.evidence.confirm', 'Send what scanners recorded?')}
        desc={t(
          'settings.ai.evidence.confirmDesc',
          'Requests, answers, tool output and package versions go to {address}, masked as you set and without login data.',
          { address }
        )}
        confirmText={t('settings.ai.masking.real.allow', 'Send')}
        disabled={saving}
        audited
        handleConfirm={allow}
      />
    </div>
  )
}
