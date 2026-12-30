'use client'

import { useState } from 'react'
import { toast } from 'sonner'
import { useSWRConfig } from 'swr'

import { Alert, AlertDescription } from '@/components/ui/alert'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { FieldError } from '@/features/shared/components/forms/field-error'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import { useTranslation } from '@/context/i18n-provider'
import { SettingsSaveBar } from '@/features/shared/components/settings-save-bar'
import { ErrorState } from '@/features/shared'
import { getErrorMessage } from '@/lib/api/error-handler'
import {
  MAX_LIMIT,
  MAX_RETENTION_DAYS,
  saveAssistantSettings,
  useAssistantSettings,
  validSettings,
  type AssistantCeiling,
  type AssistantSettingsInput,
} from '../api/use-assistant-settings'
import { ASSISTANT_STATUS_URL } from '../lib/status-key'

const CEILINGS: AssistantCeiling[] = ['public', 'internal', 'restricted']

const pick = (s: AssistantSettingsInput): AssistantSettingsInput => ({
  enabled: s.enabled,
  ceiling: s.ceiling,
  keep_prompts: s.keep_prompts,
  retention_days: s.retention_days,
  hourly_limit: s.hourly_limit,
  daily_limit: s.daily_limit,
})

/** The edits that differ from what is stored. */
const changed = (edits: Partial<AssistantSettingsInput>, stored: AssistantSettingsInput) =>
  Object.fromEntries(
    Object.entries(edits).filter(([k, v]) => v !== stored[k as keyof AssistantSettingsInput])
  ) as Partial<AssistantSettingsInput>

/** Settings > AI > Assistant: whether members may ask, what is sent, how much. */
export function AssistantSettingsCard({
  canEdit,
  ownProvider,
}: {
  canEdit: boolean
  /** The organization uses its own AI provider: restricted data may go to it. */
  ownProvider: boolean
}) {
  const { t } = useTranslation()
  const { mutate: mutateKey } = useSWRConfig()
  const { data, error, mutate } = useAssistantSettings()
  // Only what the person changed: the rest follows the server, so a save does
  // not undo what another administrator stored meanwhile.
  const [edits, setEdits] = useState<Partial<AssistantSettingsInput>>({})
  const [saving, setSaving] = useState(false)

  if (!data) {
    return (
      <Card id="ai-assistant">
        <CardContent className="py-6">
          {error ? (
            <ErrorState
              title={t('settings.ai.tabs.assistant', 'Assistant')}
              error={error}
              onRetry={() => void mutate()}
            />
          ) : (
            <Skeleton className="h-40 w-full" />
          )}
        </CardContent>
      </Card>
    )
  }

  const draft = { ...pick(data), ...edits }
  const dirty = Object.keys(changed(edits, data)).length > 0
  const valid = validSettings(draft)
  const disabled = !canEdit || saving
  const restrictedOffered = data.restricted_offered ?? ownProvider
  const set = (patch: Partial<AssistantSettingsInput>) =>
    setEdits(changed({ ...edits, ...patch }, data))

  const save = async () => {
    setSaving(true)
    try {
      await mutate(await saveAssistantSettings(draft), { revalidate: false })
      setEdits({})
      void mutateKey(ASSISTANT_STATUS_URL)
      toast.success(t('assistant.settings.saved', 'Saved'))
      return true
    } catch (err) {
      toast.error(getErrorMessage(err))
      return false
    } finally {
      setSaving(false)
    }
  }

  const ceilingLabel: Record<AssistantCeiling, string> = {
    public: t('settings.ai.useCases.class.public', 'Public'),
    internal: t('settings.ai.useCases.class.internal', 'Internal'),
    restricted: t('settings.ai.useCases.class.restricted', 'Restricted'),
  }
  const ceilingHint: Record<AssistantCeiling, string> = {
    public: t(
      'assistant.settings.ceilingHint.public',
      'Product help and the vulnerability catalog only.'
    ),
    internal: t(
      'assistant.settings.ceilingHint.internal',
      'Also findings, assets, scans and sensors.'
    ),
    restricted: t('assistant.settings.ceilingHint.restricted', 'Also campaign write-ups.'),
  }

  const number = (
    key: 'retention_days' | 'hourly_limit' | 'daily_limit',
    label: string,
    min: number,
    max: number
  ) => (
    <div className="space-y-2">
      <Label htmlFor={`assistant-${key}`}>{label}</Label>
      <Input
        id={`assistant-${key}`}
        type="number"
        inputMode="numeric"
        min={min}
        max={max}
        step={1}
        className="w-32"
        disabled={disabled}
        value={Number.isNaN(draft[key]) ? '' : String(draft[key])}
        aria-describedby={valid ? undefined : 'assistant-numbers-error'}
        aria-invalid={!Number.isInteger(draft[key]) || draft[key] < min || draft[key] > max}
        onChange={(e) => set({ [key]: e.target.value === '' ? NaN : Number(e.target.value) })}
      />
    </div>
  )

  return (
    <Card id="ai-assistant">
      <CardHeader>
        <CardTitle>{t('assistant.settings.title', 'Assistant')}</CardTitle>
        <CardDescription>
          {t(
            'assistant.settings.description',
            'Answers members from what each of them can open, and changes nothing.'
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-6">
        <div className="flex items-center justify-between gap-3">
          <div className="space-y-1">
            <Label htmlFor="assistant-enabled">
              {t('assistant.settings.enabled', 'Members can ask')}
            </Label>
            {!draft.enabled && (
              <p id="assistant-off" className="text-xs text-muted-foreground">
                {t('assistant.settings.off', 'Off: nobody can ask until it is turned on here.')}
              </p>
            )}
          </div>
          <Switch
            id="assistant-enabled"
            checked={draft.enabled}
            disabled={disabled}
            aria-describedby={draft.enabled ? undefined : 'assistant-off'}
            onCheckedChange={(enabled) => set({ enabled })}
          />
        </div>

        <div className="space-y-2">
          <Label htmlFor="assistant-ceiling">
            {t('settings.ai.useCases.ceiling', 'Most sensitive data sent')}
          </Label>
          <Select
            value={draft.ceiling}
            disabled={disabled}
            onValueChange={(v) => set({ ceiling: v as AssistantCeiling })}
          >
            <SelectTrigger id="assistant-ceiling" className="w-full sm:w-64">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {CEILINGS.map((c) => (
                <SelectItem key={c} value={c} disabled={c === 'restricted' && !restrictedOffered}>
                  {ceilingLabel[c]}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <p className="text-xs text-muted-foreground">{ceilingHint[draft.ceiling]}</p>
          {!restrictedOffered && (
            <p className="text-xs text-muted-foreground">
              {t(
                'settings.ai.useCases.restrictedNotOffered',
                '{level} needs your own AI provider, or a platform AI marked as internal.',
                { level: ceilingLabel.restricted }
              )}
            </p>
          )}
          {data.restricted_ended && (
            <Alert role="status">
              <AlertDescription>
                {t(
                  'settings.ai.useCases.restrictedEnded',
                  '{level} is off: it has not been chosen for this AI connection.',
                  { level: ceilingLabel.restricted }
                )}
              </AlertDescription>
            </Alert>
          )}
        </div>

        <div className="grid gap-4 sm:grid-cols-3">
          {number(
            'hourly_limit',
            t('assistant.settings.hourly', 'Questions an hour'),
            0,
            MAX_LIMIT
          )}
          {number('daily_limit', t('assistant.settings.daily', 'Questions a day'), 0, MAX_LIMIT)}
          {number(
            'retention_days',
            t('assistant.settings.retention', 'Keep conversations (days)'),
            1,
            MAX_RETENTION_DAYS
          )}
        </div>
        <p className="text-xs text-muted-foreground">
          {t('assistant.settings.limitHint', 'Per person; 0 is unlimited.')}
        </p>
        <p className="text-xs text-muted-foreground">
          {t(
            'assistant.settings.privateHint',
            'Conversations stay private, from administrators too.'
          )}
        </p>
        <FieldError
          id="assistant-numbers-error"
          error={
            valid
              ? null
              : t(
                  'assistant.settings.invalid',
                  'Enter whole numbers: limits from 0 to 100,000, days from 1 to 365.'
                )
          }
        />

        <label className="flex items-start gap-2 text-sm">
          <Checkbox
            className="mt-0.5"
            checked={draft.keep_prompts}
            disabled={disabled}
            onCheckedChange={(on) => set({ keep_prompts: on === true })}
          />
          {t('assistant.settings.keepPrompts', 'Keep the masked text sent to the AI provider')}
        </label>

        {canEdit && (
          <SettingsSaveBar
            label={t('assistant.settings.title', 'Assistant')}
            dirty={dirty}
            saving={saving}
            saveDisabled={!valid}
            onSave={save}
            onDiscard={() => setEdits({})}
          />
        )}
      </CardContent>
    </Card>
  )
}
