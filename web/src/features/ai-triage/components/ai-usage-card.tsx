'use client'

import { useState } from 'react'
import { toast } from 'sonner'

import Link from '@/components/link'
import { Gauge } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { AccessNotice, ErrorState } from '@/features/shared'
import { Meter } from '@/features/shared/components/meter'
import { SettingsSaveBar } from '@/features/shared/components/settings-save-bar'
import { getErrorMessage } from '@/lib/api/error-handler'

import { updateAISettings, useAISettings } from '../api/use-ai-settings'
import type { AIConfig } from '../types/ai-triage.types'
import { formatNumber } from '@/lib/app-locale'

/** The most the API accepts as a stopping point. */
const MOST_TOKENS = 1_000_000_000_000

/**
 * The organization's own monthly stopping point for calls with its own key,
 * saved with the other AI settings. Empty: none.
 */
function OwnStopField({ canEdit, onSaved }: { canEdit: boolean; onSaved?: () => void }) {
  const { t } = useTranslation()
  const { data, error, mutate } = useAISettings(true)
  // null: nothing typed, the field shows what is stored.
  const [draft, setDraft] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)

  if (!data) {
    return error ? (
      <ErrorState
        title={t('settings.ai.limits.ownStop', 'Monthly stopping point (tokens)')}
        error={error}
        onRetry={() => void mutate()}
      />
    ) : (
      <Skeleton className="h-9 w-48" />
    )
  }

  const stored = data.own_monthly_tokens ? String(data.own_monthly_tokens) : ''
  const value = draft ?? stored
  const tokens = Number(value || 0)
  const valid = Number.isInteger(tokens) && tokens >= 0 && tokens <= MOST_TOKENS
  const dirty = draft !== null && tokens !== (data.own_monthly_tokens ?? 0)

  const save = async () => {
    if (!dirty || !valid || saving) return false
    setSaving(true)
    try {
      await updateAISettings({ own_monthly_tokens: tokens })
      await mutate()
      setDraft(null)
      onSaved?.()
      toast.success(t('settings.ai.limits.ownStopSaved', 'Stopping point saved'))
      return true
    } catch (err) {
      toast.error(getErrorMessage(err))
      return false
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="space-y-1">
      <Label htmlFor="ai-own-stop">
        {t('settings.ai.limits.ownStop', 'Monthly stopping point (tokens)')}
      </Label>
      <Input
        id="ai-own-stop"
        type="number"
        min={0}
        step={1}
        className="max-w-xs"
        placeholder={t('settings.ai.limits.ownStopNone', 'None')}
        value={value}
        disabled={!canEdit || saving}
        aria-invalid={!valid}
        aria-describedby="ai-own-stop-hint"
        onChange={(e) => setDraft(e.target.value)}
      />
      <p
        id="ai-own-stop-hint"
        className={valid ? 'text-sm text-muted-foreground' : 'text-sm text-destructive'}
      >
        {valid
          ? t(
              'settings.ai.limits.ownStopHint',
              'Optional. AI calls stop when this month reaches it. Empty: they do not stop.'
            )
          : t('settings.ai.limits.ownStopInvalid', 'Enter a whole number of tokens, or nothing.')}
      </p>
      {canEdit && (
        <SettingsSaveBar
          label={t('settings.ai.limits.ownStop', 'Monthly stopping point (tokens)')}
          dirty={dirty}
          saving={saving}
          saveDisabled={!valid}
          onSave={save}
          onDiscard={() => setDraft(null)}
        />
      )}
    </div>
  )
}

/**
 * This month's AI use against the limit of whoever pays, and where the other
 * limit on what reaches an AI lives (the highest TLP, in the MCP policy). With
 * the platform's key the platform administrator sets the monthly limit and the
 * organization reads it here; with its own key the organization may set a
 * stopping point of its own.
 */
export function AIUsageCard({
  config,
  isLoading = false,
  error,
  onRetry,
  canEdit = false,
}: {
  canEdit?: boolean
  config?: AIConfig
  isLoading?: boolean
  error?: unknown
  onRetry?: () => void
}) {
  const { t } = useTranslation()
  const limit = config?.monthlyTokenLimit ?? 0
  const used = config?.tokensUsedThisMonth ?? 0
  const spent = limit > 0 && used >= limit
  const own = config?.tokenPayer === 'organization'

  return (
    <Card id="ai-usage">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Gauge className="h-4 w-4" aria-hidden />
          {t('settings.ai.limits.title', 'Use and limits')}
        </CardTitle>
        <CardDescription>
          {own
            ? t(
                'settings.ai.limits.ownDescription',
                'Tokens used with your own AI key this month. Your AI provider bills them.'
              )
            : t(
                'settings.ai.limits.description',
                'Tokens used by AI triage this month. The monthly limit is set by your platform administrator.'
              )}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {!config || error ? (
          error ? (
            <ErrorState
              title={t('settings.ai.limits.title', 'Use and limits')}
              error={error}
              onRetry={onRetry}
            />
          ) : isLoading ? (
            <Skeleton className="h-6 w-1/2" />
          ) : (
            <AccessNotice
              kind="no_access"
              title={t('settings.ai.limits.title', 'Use and limits')}
            />
          )
        ) : limit > 0 ? (
          <div className="space-y-2">
            <p className="text-sm">
              {t('settings.ai.usage', 'This month: {used} of {limit} tokens used.', {
                used: formatNumber(used),
                limit: formatNumber(limit),
              })}
            </p>
            <Meter
              value={used}
              max={limit}
              tone={spent ? 'warning' : 'default'}
              label={t('settings.ai.limits.meter', '{used} of {limit} tokens used this month', {
                used: formatNumber(used),
                limit: formatNumber(limit),
              })}
            />
            {spent && (
              <p className="text-sm text-muted-foreground">
                {own
                  ? t(
                      'settings.ai.limits.ownSpent',
                      "Your organization's stopping point is reached: new analyses wait until next month or until it is raised here."
                    )
                  : t(
                      'settings.ai.limits.spent',
                      'The limit is reached: new analyses wait until next month or until your platform administrator raises it.'
                    )}
              </p>
            )}
          </div>
        ) : (
          <p className="text-sm text-muted-foreground">
            {own
              ? t('settings.ai.limits.ownUsage', 'This month: {used} tokens used.', {
                  used: formatNumber(used),
                })
              : t(
                  'settings.ai.limits.noLimit',
                  'This month: {used} tokens used. No monthly limit is set.',
                  { used: formatNumber(used) }
                )}
          </p>
        )}

        {own && !error && <OwnStopField canEdit={canEdit} onSaved={onRetry} />}

        <div className="flex flex-col gap-2 rounded-md border p-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="space-y-1">
            <p className="text-sm font-medium">
              {t('settings.ai.limits.tlpTitle', 'Highest TLP sent to AI')}
            </p>
            <p className="text-sm text-muted-foreground">
              {t(
                'settings.ai.limits.tlpBody',
                'Pentest campaigns above this level are never sent to an AI. It is one policy for AI triage and AI assistants.'
              )}
            </p>
          </div>
          <Button asChild variant="outline" size="sm" className="shrink-0">
            <Link href="/settings/mcp?tab=policy">
              {t('settings.ai.limits.tlpLink', 'Open the policy')}
            </Link>
          </Button>
        </div>
      </CardContent>
    </Card>
  )
}
