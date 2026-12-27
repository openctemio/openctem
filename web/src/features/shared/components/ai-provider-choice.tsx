'use client'

import { useCallback, useState } from 'react'

import { Input } from '@/components/ui/input'
import {
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectLabel,
  SelectSeparator,
} from '@/components/ui/select'
import { useTranslation } from '@/context/i18n-provider'
import { isOwnAddress, requestAddress, type AIConnectionDraft } from '@/lib/ai-connection'
import {
  AI_PRESETS,
  findPreset,
  presetAddress,
  presetOf,
  validPresetPart,
  type PresetChoice,
} from '@/lib/ai-presets'
import { useExamplePlaceholder } from '@/features/shared/lib/example-placeholder'
import { SettingsField } from './settings-fields'

const PRESET = 'preset:'
const NOTHING = { signIn: '', caPem: '', headers: null }

/** The fields of a connection a choice fills in. */
export interface AIConnectionTarget {
  provider: string
  baseUrl: string
  /** Given for another receiver: nothing typed for the one before stays, nor its key. */
  advanced?: Pick<AIConnectionDraft, 'signIn' | 'caPem' | 'headers'>
}

/**
 * The provider list of an AI connection with the ready-made choices in it.
 * `fill` puts what was picked into the form.
 */
export function useAIProviderChoice(
  saved: { provider: string; base_url: string },
  provider: string,
  baseUrl: string,
  fill: (target: AIConnectionTarget) => void
) {
  const [choice, setChoice] = useState<PresetChoice | undefined>(() =>
    findPreset(saved.provider, saved.base_url)
  )
  const preset = choice && presetOf(choice.id)
  const reset = useCallback(
    () => setChoice(findPreset(saved.provider, saved.base_url)),
    [saved.provider, saved.base_url]
  )
  return {
    preset,
    part: choice?.part ?? '',
    /** The value of the select. */
    value: preset ? PRESET + preset.id : provider,
    pick: (value: string) => {
      const next = value.startsWith(PRESET) ? presetOf(value.slice(PRESET.length)) : undefined
      if (!next) {
        setChoice(undefined)
        fill({ provider: value, baseUrl, advanced: preset && NOTHING })
        return
      }
      setChoice({ id: next.id, part: '' })
      fill({
        provider: next.provider,
        baseUrl: presetAddress(next, ''),
        advanced: { ...NOTHING, signIn: next.signIn ?? '' },
      })
    },
    /** The format a test found: the receiver is the same, so everything typed stays. */
    takeFormat: (format: string) => {
      setChoice(undefined)
      fill({ provider: format, baseUrl })
    },
    setPart: (part: string) => {
      if (!preset) return
      setChoice({ id: preset.id, part })
      fill({ provider: preset.provider, baseUrl: presetAddress(preset, part) })
    },
    reset,
  }
}

/** The list: providers by name, then servers and gateways by their format. */
export function AIProviderOptions({
  providers,
  label,
}: {
  /** What the server offers. */
  providers: readonly string[]
  label: (provider: string) => string
}) {
  const { t } = useTranslation()
  const formats = providers.filter(isOwnAddress)
  const item = (value: string, name: string) => (
    <SelectItem key={value} value={value}>
      {name}
    </SelectItem>
  )
  return (
    <SelectContent>
      <SelectGroup>
        {providers.filter((p) => !isOwnAddress(p)).map((p) => item(p, label(p)))}
        {AI_PRESETS.filter((p) => providers.includes(p.provider)).map((p) =>
          item(PRESET + p.id, p.name)
        )}
      </SelectGroup>
      {formats.length > 0 && (
        <>
          <SelectSeparator />
          <SelectGroup>
            <SelectLabel>
              {t(
                'settings.aiConnection.choice.server',
                'Your own server or a gateway: vLLM, Ollama, llama.cpp, LM Studio, LiteLLM'
              )}
            </SelectLabel>
            {formats.map((p) => item(p, label(p)))}
          </SelectGroup>
        </>
      )}
    </SelectContent>
  )
}

/** What a ready-made choice still asks for, and what to know about it. */
export function AIPresetFields({
  id,
  choice,
  model,
  required,
  disabled,
  className,
}: {
  id: string
  choice: ReturnType<typeof useAIProviderChoice>
  model: string
  /** Say so while the region or the name is empty. */
  required?: boolean
  disabled?: boolean
  className?: string
}) {
  const { t } = useTranslation()
  const example = useExamplePlaceholder()
  const { preset, part, setPart } = choice
  if (!preset) return null
  const address = requestAddress(preset.provider, presetAddress(preset, part), model)
  const goesTo =
    address && t('settings.ai.source.requestsGoTo', 'Requests go to {address}', { address })
  const note =
    preset.note === 'keyOnly'
      ? t(
          'settings.aiConnection.choice.keyOnly',
          'Only an API key works for now, and it can expire.'
        )
      : preset.note === 'azureModel'
        ? t(
            'settings.aiConnection.choice.azureModel',
            'The model is the name of your deployment in Azure.'
          )
        : ''
  return (
    <div className={className}>
      {preset.part && (
        <SettingsField
          id={`${id}-part`}
          label={
            preset.part === 'awsRegion'
              ? t('settings.aiConnection.choice.awsRegion', 'AWS region')
              : t('settings.aiConnection.choice.azureResource', 'Azure resource name')
          }
          error={
            part === ''
              ? required
                ? t('settings.aiConnection.choice.partMissing', 'Required.')
                : undefined
              : validPresetPart(part)
                ? undefined
                : t('settings.aiConnection.choice.partError', 'Letters, digits and - only.')
          }
        >
          {(control) => (
            <Input
              {...control}
              value={part}
              onChange={(e) => setPart(e.target.value)}
              disabled={disabled}
              autoComplete="off"
              spellCheck={false}
              placeholder={example(preset.part === 'awsRegion' ? 'eu-west-1' : 'my-resource')}
            />
          )}
        </SettingsField>
      )}
      {goesTo && (
        <p className="text-cap [overflow-wrap:anywhere] text-muted-foreground">{goesTo}</p>
      )}
      {note && <p className="text-cap text-muted-foreground">{note}</p>}
    </div>
  )
}
