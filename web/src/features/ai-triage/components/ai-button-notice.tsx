'use client'

import { useId } from 'react'
import { AlertTriangle } from 'lucide-react'

import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { useTranslation } from '@/context/i18n-provider'
import { Permission, useHasPermission } from '@/lib/permissions'

import type { AISettings } from '../api/use-ai-settings'
import type { AIConfig } from '../types/ai-triage.types'

/**
 * Settings > AI: why findings show no AI triage button, and what to do about
 * each reason. The button itself is simply absent (ai-triage-button.tsx), so
 * this is the place that explains it. All reasons at once: turning AI triage
 * on does not help while the platform has no provider.
 */
export function AIButtonNotice({
  settings,
  config,
  canEdit,
}: {
  settings?: AISettings
  config?: AIConfig
  canEdit: boolean
}) {
  const { t } = useTranslation()
  const titleId = useId()
  const canTrigger = useHasPermission(Permission.AITriageTrigger)
  if (!settings || !config) return null

  const reasons: string[] = []
  if (!settings.enabled) {
    reasons.push(
      canEdit
        ? t('settings.ai.noButton.off', 'AI check is off. Turn it on below.')
        : t(
            'settings.ai.noButton.offReader',
            'AI check is off. An owner or administrator turns it on.'
          )
    )
  }
  if (settings.source === 'off') {
    reasons.push(
      t('settings.ai.noButton.sourceOff', 'The AI source is Off. Choose another one below.')
    )
  }
  if (settings.source === 'platform' && config.platformConfigured === false) {
    reasons.push(
      t(
        'settings.ai.noButton.platform',
        'No AI provider is set up. A platform administrator adds one in the console, under Settings > AI > AI provider.'
      )
    )
  }
  if (config.reason === 'own_provider_not_allowed') {
    reasons.push(
      t(
        'settings.ai.noButton.ownNotAllowed',
        'The platform does not allow own providers. Choose Platform AI below.'
      )
    )
  }
  if (config.reason === 'own_provider_not_configured') {
    reasons.push(
      t(
        'settings.ai.noButton.ownIncomplete',
        'Your own provider is not set up completely. Finish it below.'
      )
    )
  }
  if (config.reason === 'budget_exhausted') {
    reasons.push(
      t(
        'settings.ai.noButton.budget',
        'This month’s AI allowance is used up. It starts again next month.'
      )
    )
  }
  if (config.reason === 'own_limit_reached') {
    reasons.push(
      t(
        'settings.ai.noButton.ownLimit',
        'Your organization’s own monthly AI limit is used up. Change it under Limits, or wait for next month.'
      )
    )
  }
  if (!canTrigger) {
    reasons.push(
      t(
        'settings.ai.noButton.role',
        'Your role does not include giving findings to AI. Ask an administrator for it.'
      )
    )
  }
  if (reasons.length === 0) return null

  return (
    <Alert role="status" aria-labelledby={titleId}>
      <AlertTriangle className="h-4 w-4" aria-hidden />
      <AlertTitle id={titleId}>
        {t('settings.ai.noButton.title', 'AI check button is not shown')}
      </AlertTitle>
      <AlertDescription>
        {reasons.map((text) => (
          <p key={text}>{text}</p>
        ))}
      </AlertDescription>
    </Alert>
  )
}
