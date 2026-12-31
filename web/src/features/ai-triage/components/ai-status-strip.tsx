'use client'

import { useTranslation } from '@/context/i18n-provider'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import { MetricStrip, type MetricStripItem } from '@/features/shared/components/metric-strip'

import type { AISettings } from '../api/use-ai-settings'
import type { AIMaskingPolicy } from '../api/use-ai-masking'
import type { AIConfig } from '../types/ai-triage.types'
import { formatNumber } from '@/lib/app-locale'
import { subjectText } from '@/lib/subject-text'
import { formatPercent } from '@/lib/format-metric'

export type AISettingsTab =
  'provider' | 'use-cases' | 'assistant' | 'features' | 'limits' | 'activity'

interface AIStatusStripProps {
  settings?: AISettings
  config?: AIConfig
  /** The last read of `config` failed. Without it, no `config` means that the person may not read it. */
  configFailed?: boolean
  masking?: AIMaskingPolicy | null
  loading?: boolean
  /** A failed read behind the tiles: they show a dash with this as the reason. */
  error?: unknown
  onTab: (tab: AISettingsTab) => void
}

/**
 * Settings > AI at a glance (api: docs/architecture/ai-triage.md): whether
 * AI triage is on, where the AI comes from, this month's use against the
 * limit, automatic triage and masking. Each tile opens the tab that changes
 * it, so the strip follows the page anatomy rule (every tile acts). A tile
 * is never marked as the open tab: the tab row below shows where you are.
 */
export function AIStatusStrip({
  settings,
  config,
  configFailed,
  masking,
  loading,
  error,
  onTab,
}: AIStatusStripProps) {
  const { t, locale } = useTranslation()
  const on = settings?.enabled === true && settings?.source !== 'off'
  const missing = config?.platformConfigured === false
  const limit = config?.monthlyTokenLimit ?? 0
  const used = config?.tokensUsedThisMonth ?? 0
  // The model in use gets real data: nothing of these is masked for it.
  const real = masking?.connection?.real_data === true
  const masked = real ? 0 : (masking?.classes.filter((c) => c.masked).length ?? 0)
  const classes = masking?.classes.length ?? 0

  // A part that was not read has no value, never "Off" or 0.
  const notRead = (
    <EmptyCell
      title={
        configFailed
          ? t('common.metricsFailed', 'Could not read these numbers.')
          : t('common.noAccessTo', 'You do not have access to {title}', {
              title: subjectText(t('settings.ai.limits.title', 'Use and limits'), locale),
            })
      }
    />
  )

  const source =
    settings?.source === 'own'
      ? t('settings.ai.status.sourceOwn', 'Own provider')
      : settings?.source === 'off'
        ? t('settings.ai.status.sourceOff', 'Off')
        : missing
          ? t('settings.ai.status.sourceMissing', 'Not set up')
          : t('settings.ai.status.sourcePlatform', 'Platform AI')

  const items: MetricStripItem[] = [
    {
      key: 'triage',
      label: t('settings.ai.status.triage', 'AI triage'),
      value: on ? t('settings.ai.status.on', 'On') : t('settings.ai.status.off', 'Off'),
      onClick: () => onTab('provider'),
    },
    {
      key: 'source',
      label: t('settings.ai.status.source', 'Source'),
      value: source,
      hint: config?.model || undefined,
      onClick: () => onTab('provider'),
    },
    {
      key: 'month',
      label: t('settings.ai.status.month', 'This month'),
      value: !config
        ? notRead
        : limit > 0
          ? formatPercent(Math.min(100, (used / limit) * 100))
          : formatNumber(used),
      hint: !config
        ? undefined
        : limit > 0
          ? t('settings.ai.status.monthOfLimit', 'of {limit} tokens', {
              limit: formatNumber(limit),
            })
          : t('settings.ai.status.monthNoLimit', 'tokens, no limit'),
      tone: limit > 0 && used >= limit ? 'warning' : 'default',
      onClick: () => onTab('limits'),
    },
    {
      key: 'auto',
      label: t('settings.ai.status.auto', 'Automatic triage'),
      value: !config
        ? notRead
        : config.autoTriageEnabled
          ? t('settings.ai.status.on', 'On')
          : t('settings.ai.status.off', 'Off'),
      onClick: () => onTab('features'),
    },
    {
      key: 'masking',
      label: t('settings.ai.status.masking', 'Masked data kinds'),
      value: classes > 0 ? `${masked}/${classes}` : notRead,
      hint: real ? t('settings.ai.status.maskingReal', 'real data is on') : undefined,
      onClick: () => onTab('limits'),
    },
  ]

  return <MetricStrip items={items} loading={loading} error={error} />
}
