'use client'

import { useTranslation } from '@/context/i18n-provider'
import { lowerSeverityMessage, notFiledMessage } from '../lib/messages'
import type { AITriageResult } from '../types'

/** What a person must know before using an answer. Nothing to say renders nothing. */
export function AnswerNotes({
  result,
}: {
  result: Pick<AITriageResult, 'olderInformation' | 'severityNeedsPerson' | 'notFiled'>
}) {
  const { t } = useTranslation()
  const notes = [
    result.olderInformation
      ? t(
          'findings.aiTriage.olderInformation',
          'Asked with older information. Ask again to use what is known now.'
        )
      : '',
    lowerSeverityMessage(t, result.severityNeedsPerson),
    notFiledMessage(t, result.notFiled),
  ].filter(Boolean)
  return notes.map((note) => (
    <p key={note} className="text-sm text-muted-foreground">
      {note}
    </p>
  ))
}
