'use client'

import { useState } from 'react'
import { toast } from 'sonner'

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'
import { getErrorMessage } from '@/lib/api/error-handler'

import { type McpPolicy, setFindingDetails } from '../api/connections'

interface FindingDetailsCardProps {
  policy: McpPolicy
  canEdit: boolean
  /** May turn it off, also when turning it on is for others. */
  canStop?: boolean
}

/**
 * Whether connected applications may read details and evidence of findings.
 * Apart from the policy form: it takes effect at once, turning it on asks for
 * a second factor, and saving the form never changes it.
 */
export function FindingDetailsCard({
  policy,
  canEdit,
  canStop = canEdit,
}: FindingDetailsCardProps) {
  const { t } = useTranslation()
  const [confirming, setConfirming] = useState(false)
  const [saving, setSaving] = useState(false)

  const save = async (on: boolean) => {
    setSaving(true)
    try {
      await setFindingDetails(on)
      toast.success(
        on
          ? t('mcp.details.turnedOn', 'Applications may read details when their person agrees')
          : t('mcp.details.turnedOff', 'No application reads details of findings any more')
      )
      setConfirming(false)
    } catch (err) {
      toast.error(getErrorMessage(err, t('mcp.publishers.saveFailed', 'Could not save')))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('mcp.details.title', 'Details and evidence of findings')}</CardTitle>
        <CardDescription>
          {t(
            'mcp.details.description',
            'Without this, applications see the title, severity and state of a finding, too little to judge whether it is real.'
          )}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <div className="flex items-start justify-between gap-4">
          <div className="space-y-1">
            <Label htmlFor="mcp-finding-details">
              {t('mcp.details.label', 'Allow details and evidence')}
            </Label>
            <p id="mcp-finding-details-hint" className="text-muted-foreground text-sm">
              {t(
                'mcp.details.hint',
                'Only verified applications, and only when the person who connects one agrees.'
              )}
            </p>
            <p className="text-muted-foreground text-sm">
              {t(
                'mcp.details.reconnect',
                'People who are connected already have to connect again. The model under AI settings has its own switch.'
              )}
            </p>
          </div>
          <Switch
            id="mcp-finding-details"
            checked={!!policy.finding_details}
            disabled={!(policy.finding_details ? canStop : canEdit) || saving}
            aria-describedby="mcp-finding-details-hint"
            onCheckedChange={(v) => (v ? setConfirming(true) : void save(false))}
          />
        </div>
      </CardContent>

      <ConfirmDialog
        open={confirming}
        onOpenChange={(v) => !v && !saving && setConfirming(false)}
        destructive
        title={t('mcp.details.confirmTitle', 'Let details of findings leave?')}
        desc={t(
          'mcp.details.confirmDesc',
          'Descriptions, comments, history, addresses, code and recorded requests can then reach the applications members connect, and their AI models.'
        )}
        confirmText={t('mcp.details.confirm', 'Allow')}
        isLoading={saving}
        handleConfirm={() => save(true)}
      >
        <p className="text-muted-foreground text-sm">
          {t(
            'mcp.details.leakedSecrets',
            'For a leaked secret, the lines around it are sent with its value hidden.'
          )}{' '}
          {t(
            'mcp.details.warning',
            'Login data is removed first, and most passwords written in ordinary words, but not all. Do not write passwords into texts. Host names stay readable, and what was sent cannot be taken back.'
          )}
        </p>
      </ConfirmDialog>
    </Card>
  )
}
