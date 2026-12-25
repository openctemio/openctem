'use client'

import { useId, useState } from 'react'

import { useTranslation } from '@/context/i18n-provider'
import type { AITestFindings } from '@/lib/ai-connection'

/**
 * The model names a connection test found. They belong to the address they came
 * from: another provider or address on the page has none.
 */
export function useAIModels(provider: string, baseUrl: string) {
  const listId = useId()
  const at = `${provider}\n${baseUrl.trim()}`
  const [found, setFound] = useState<{ at: string; models: string[] }>()
  const models = found?.at === at ? found.models : []
  return {
    models,
    /** For the `list` of the Model input. */
    listId: models.length > 0 ? listId : undefined,
    keep: (names: string[] | undefined) => setFound({ at, models: names ?? [] }),
  }
}

/** The names behind the Model input, and that there are some. */
export function AIModelNames({ from }: { from: ReturnType<typeof useAIModels> }) {
  const { t } = useTranslation()
  if (!from.listId) return null
  return (
    <>
      <datalist id={from.listId}>
        {from.models.map((m) => (
          <option key={m} value={m} />
        ))}
      </datalist>
      <p className="text-cap text-muted-foreground">
        {t('settings.aiConnection.modelsFound', 'Models on the server: {count}. Type to choose.', {
          count: from.models.length,
        })}
      </p>
    </>
  )
}

/** What a test found out besides that the connection works. */
export function AITestNotes({
  tested,
  chooseModel,
  className,
}: {
  tested?: AITestFindings
  /** The address works and a model is missing. */
  chooseModel?: boolean
  className?: string
}) {
  const { t } = useTranslation()
  if (!tested) return null
  const notes = [
    chooseModel &&
      (tested.models?.length
        ? t('settings.ai.source.test.choose_model', 'The address works. Choose a model.')
        : t(
            'settings.aiConnection.noModelList',
            'The server does not list its models. Enter the name of the model.'
          )),
    tested.window === 'too_small' &&
      t(
        'settings.aiConnection.windowTooSmall',
        'It does not take a question as long as a typical finding. Raise the context length of the model on the server, or choose another model.'
      ),
    tested.window === 'not_checked' &&
      t(
        'settings.aiConnection.windowNotChecked',
        'Not checked: whether a question as long as a typical finding fits.'
      ),
    tested.json_refused &&
      t(
        'settings.ai.source.test.jsonRefused',
        'This server does not take the JSON option. It works without it; an answer that cannot be read is asked again.'
      ),
    tested.usage_missing &&
      t(
        'settings.ai.source.test.usageMissing',
        'This server does not report tokens, so the monthly allowance is counted from an estimate.'
      ),
  ].filter(Boolean)
  return notes.map((note) => (
    <p key={String(note)} className={className}>
      {note}
    </p>
  ))
}

/** The format chosen did not answer, another one did, and the form took it. */
export function AIFormatTaken({ name, className }: { name: string; className?: string }) {
  const { t } = useTranslation()
  return (
    <p className={className} role="status">
      {t(
        'settings.aiConnection.formatFound',
        'This address answers as {provider}. It is now selected. Test again.',
        { provider: name }
      )}
    </p>
  )
}
