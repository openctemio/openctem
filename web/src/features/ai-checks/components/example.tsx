'use client'

/** A finding beside what the AI says of it. */
import { useEffect } from 'react'

import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { ErrorState } from '@/features/shared/components/error-state'
import { useCheckAnswer } from '../api/use-ai-checks'
import { AnswerPanel } from './answer-panel'
import { FindingPanel } from './finding-panel'

export function Example({
  checkId,
  findingId,
  onOpened,
}: {
  checkId: string
  findingId: string
  /** The answer is on the screen: the server has noted it as looked at. */
  onOpened?: (findingId: string) => void
}) {
  const { t } = useTranslation()
  const { data, error, mutate } = useCheckAnswer(checkId, findingId)
  const loaded = !!data
  useEffect(() => {
    if (loaded) onOpened?.(findingId)
  }, [loaded, findingId, onOpened])
  return (
    <div className="space-y-4">
      {data ? (
        <AnswerPanel answer={data} />
      ) : error ? (
        <ErrorState
          title={t('aiWork.answer.label', 'What the AI says')}
          error={error}
          onRetry={() => void mutate()}
        />
      ) : (
        <Skeleton className="h-32 w-full rounded-lg" />
      )}
      <FindingPanel findingId={findingId} />
    </div>
  )
}
