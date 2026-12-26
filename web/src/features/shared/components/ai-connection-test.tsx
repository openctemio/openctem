'use client'

import { useTranslation } from '@/context/i18n-provider'
import type { AITestFindings } from '@/lib/ai-connection'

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
        : tested.list_denied
          ? t(
              'settings.aiConnection.modelListDenied',
              'This key may not list the models. Enter the name of the model.'
            )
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
