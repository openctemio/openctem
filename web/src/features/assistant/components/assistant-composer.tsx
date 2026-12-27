'use client'

import { forwardRef } from 'react'
import { ArrowUp, Square } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { Textarea } from '@/components/ui/textarea'
import { useTranslation } from '@/context/i18n-provider'

/** The API's limit for one question. */
export const MAX_QUESTION_LENGTH = 4000

interface AssistantComposerProps {
  value: string
  onChange: (value: string) => void
  running: boolean
  onSend: (question: string) => void
  onStop: () => void
  /** The up arrow in an empty box: the last question, to change and ask anew. */
  onEditLast: () => string
  /** Why nothing can be asked now; the box is closed. */
  closed?: string
}

/** The question box: Enter asks, Shift+Enter starts a new line. */
export const AssistantComposer = forwardRef<HTMLTextAreaElement, AssistantComposerProps>(
  function AssistantComposer(
    { value, onChange, running, onSend, onStop, onEditLast, closed },
    ref
  ) {
    const { t } = useTranslation()
    const question = value.trim()
    const send = () => {
      if (question && !running && !closed) onSend(question)
    }
    return (
      <form
        className="flex items-end gap-2 py-3"
        onSubmit={(e) => {
          e.preventDefault()
          send()
        }}
      >
        <Textarea
          ref={ref}
          rows={1}
          value={value}
          maxLength={MAX_QUESTION_LENGTH}
          aria-label={t('assistant.question', 'Question')}
          placeholder={closed ?? t('assistant.placeholder', 'Ask about your data or the product')}
          disabled={closed !== undefined}
          className="max-h-40 min-h-9 resize-none py-1.5"
          onChange={(e) => onChange(e.target.value)}
          onKeyDown={(e) => {
            // Not while an input method is composing (Vietnamese, Japanese…).
            if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
              e.preventDefault()
              send()
            } else if (e.key === 'ArrowUp' && !value) {
              const last = onEditLast()
              if (last) {
                e.preventDefault()
                onChange(last)
              }
            }
          }}
        />
        {running ? (
          <Button
            type="button"
            variant="outline"
            size="icon"
            aria-label={t('assistant.stop', 'Stop')}
            title={t('assistant.stop', 'Stop')}
            onClick={onStop}
          >
            <Square aria-hidden />
          </Button>
        ) : (
          <Button
            type="submit"
            size="icon"
            aria-label={t('assistant.send', 'Send')}
            title={t('assistant.send', 'Send')}
            disabled={!question || closed !== undefined}
          >
            <ArrowUp aria-hidden />
          </Button>
        )}
      </form>
    )
  }
)
