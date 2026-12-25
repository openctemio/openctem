'use client'

import { AlertCircle } from 'lucide-react'

import { Alert, AlertDescription } from '@/components/ui/alert'
import { useTranslation } from '@/context/i18n-provider'
import { formatDate } from '@/lib/app-locale'

import { triageFailureMessage } from '../lib/messages'
import type { AITriageResult } from '../types'
import { AITriageButton } from './ai-triage-button'

/**
 * One line above a finding's last AI answer: the newer AI triage failed, when
 * and why, with "Try again" for whoever may ask. Never the AI provider's own text.
 */
export function FailedTriageNotice({
  findingId,
  run,
  earlierAnswer,
}: {
  findingId: string
  run: AITriageResult
  /** An earlier answer is shown below. */
  earlierAnswer: boolean
}) {
  const { t } = useTranslation()
  const vars = {
    time: formatDate(new Date(run.completedAt ?? run.createdAt), {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    }),
    reason: triageFailureMessage(t, run.errorCode, run.llmModel),
  }
  return (
    <Alert>
      <AlertCircle aria-hidden />
      <AlertDescription className="flex flex-wrap items-center justify-between gap-2 space-y-0">
        <span>
          {earlierAnswer
            ? t(
                'findings.aiTriage.failed.newer',
                'A newer AI triage failed on {time}. {reason}',
                vars
              )
            : t('findings.aiTriage.failed.only', 'AI triage failed on {time}. {reason}', vars)}
        </span>
        <AITriageButton
          findingId={findingId}
          size="sm"
          retryLabel={t('findings.aiTriage.failed.tryAgain', 'Try again')}
        />
      </AlertDescription>
    </Alert>
  )
}
