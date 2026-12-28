'use client'

/** The model of an AI connection (spec: server/docs/specs/ai-model-field.md). */

import { useEffect, useRef, useState } from 'react'
import { RefreshCw } from 'lucide-react'

import { IconButton } from '@/components/ui/icon-button'
import { SuggestInput } from '@/components/ui/suggest-input'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'
import { SettingsField } from './settings-fields'

/**
 * What reading the names gave: the names (none: the server has no list, or
 * `denied` it to this key), or why not.
 */
export type AIModelsAnswer = { models: string[]; denied?: boolean } | { problem: string }

/** What decides where a request goes and as whom. A limit or the model does not. */
const DESTINATION = [
  'provider',
  'base_url',
  'allow_private',
  'sign_in',
  'ca_pem',
  'headers',
  'api_key',
] as const

type Found = { at: string } & (
  | { state: 'loading' }
  | { state: 'read'; models: string[]; denied?: boolean }
  | { state: 'failed'; problem: string }
)

/**
 * The names of the models of a connection. They belong to the connection they
 * were read with: for another one on the page there are none, also when an
 * answer comes late.
 */
export function useAIModels(
  connection: { [key in (typeof DESTINATION)[number]]?: unknown },
  read: () => Promise<AIModelsAnswer>,
  /** Takes the only model of a server; keeps what is typed. */
  fill: (name: string) => void
) {
  const at = JSON.stringify(DESTINATION.map((k) => connection[k] ?? null))
  const [found, setFound] = useState<Found>()
  const turn = useRef(0)
  const here = useRef(at)
  useEffect(() => {
    here.current = at
  }, [at])

  const now = found?.at === at ? found : undefined
  const load = async () => {
    const mine = ++turn.current
    setFound({ at, state: 'loading' })
    const answer = await read()
    if (turn.current !== mine) return
    if ('problem' in answer) {
      setFound({ at, state: 'failed', problem: answer.problem })
      return
    }
    setFound({ at, state: 'read', models: answer.models, denied: answer.denied })
    if (answer.models.length === 1 && here.current === at) fill(answer.models[0])
  }
  return {
    now,
    load: () => {
      if (now?.state !== 'loading') void load()
    },
    /** The names a connection test found on its way. */
    keep: (models: string[] | undefined) => {
      if (!models?.length) return
      turn.current++
      setFound({ at, state: 'read', models })
    },
  }
}

export interface AIModelFieldProps {
  id: string
  label: string
  value: string
  onChange: (name: string) => void
  models: ReturnType<typeof useAIModels>
  /** Everything the connection needs is filled in, so the names can be read. */
  ready: boolean
  disabled?: boolean
  error?: string
  placeholder?: string
  className?: string
}

/**
 * The model: typed, or chosen from the names the provider has. Opening the
 * list reads them once, the button beside the field reads them again. The line
 * under the field says what is going on; typing works whatever it says.
 */
export function AIModelField({
  id,
  label,
  value,
  onChange,
  models,
  ready,
  disabled,
  error,
  placeholder,
  className,
}: AIModelFieldProps) {
  const { t } = useTranslation()
  const [expanded, setExpanded] = useState(false)
  const { now, load } = models
  const names = now?.state === 'read' ? now.models : []
  const typed = value.trim()
  const only = names.length === 1 && names[0] === typed

  const status = () => {
    if (now?.state === 'loading') return t('settings.aiConnection.modelsLoading', 'Loading models…')
    if (now?.state === 'failed')
      return `${now.problem} ${t('settings.aiConnection.modelsTypeAnyway', 'You can still type the name.')}`
    if (now?.state === 'read') {
      if (names.length === 0 && now.denied)
        return t(
          'settings.aiConnection.modelListDenied',
          'This key may not list the models. Enter the name of the model.'
        )
      if (names.length === 0)
        return t(
          'settings.aiConnection.noModelList',
          'The server does not list its models. Enter the name of the model.'
        )
      if (only)
        return t(
          'settings.aiConnection.modelsOnly',
          'This provider has one model, and it is filled in.'
        )
      if (typed && !expanded && !names.includes(typed))
        return t(
          'settings.aiConnection.modelNotListed',
          'Not in the list of this provider. You can still use it.'
        )
      return t('settings.aiConnection.modelsFound', 'Models to choose from: {count}.', {
        count: names.length,
      })
    }
    return ready
      ? t('settings.aiConnection.modelsReady', 'Choose from the list or type a name.')
      : t(
          'settings.aiConnection.modelsNotReady',
          'Fill in the connection to choose from a list, or type a name.'
        )
  }

  return (
    <SettingsField
      id={id}
      label={label}
      error={error}
      className={className}
      hint={
        disabled ? undefined : (
          // Always there: a live region that appears with its text is not read out.
          <span role="status" className={cn('block', now?.state === 'failed' && 'text-foreground')}>
            {error && !now ? '' : status()}
          </span>
        )
      }
    >
      {(control) => (
        <div className="flex min-w-0 max-w-(--field-max) items-center gap-2">
          <SuggestInput
            {...control}
            value={value}
            onValueChange={onChange}
            options={only ? [] : names}
            listLabel={t('settings.aiConnection.modelsList', 'Models')}
            toggleLabel={t('settings.aiConnection.modelsShow', 'Show models')}
            onOpen={() => {
              if (ready && !now) load()
            }}
            onExpandedChange={setExpanded}
            disabled={disabled}
            placeholder={placeholder}
          />
          {!disabled && (
            <IconButton
              type="button"
              variant="outline"
              label={t('settings.aiConnection.modelsReload', 'Load models again')}
              disabled={!ready}
              onClick={load}
            >
              <RefreshCw className={cn(now?.state === 'loading' && 'animate-spin')} aria-hidden />
            </IconButton>
          )}
        </div>
      )}
    </SettingsField>
  )
}
