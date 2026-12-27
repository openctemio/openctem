'use client'

/**
 * Below an AI answer on a finding: whose AI it is, and whether somebody has
 * looked at it. While it differs and nobody has, the finding can be kept as it
 * is here.
 */
import { useSWRConfig } from 'swr'

import { useTranslation } from '@/context/i18n-provider'
import { RelativeTime } from '@/features/shared/components/relative-time'
import { toDisplayText } from '@/lib/untrusted-text'
import { getTriageCacheKey } from '../api'
import type { AITriageResult } from '../types'
import { KeepAnswerButton } from './keep-answer-button'

export function AnswerStands({
  findingId,
  answerId,
  result,
}: {
  findingId: string
  /** The answer that is shown. */
  answerId: string
  /** The finding's latest run, which says where the finding stands. */
  result: AITriageResult
}) {
  const { t } = useTranslation()
  const { mutate } = useSWRConfig()
  const giver = toDisplayText(result.givenBy?.name ?? '', 80)
  const { look, needsLook } = result
  if (!giver && !look && !needsLook) return null
  const who = toDisplayText(look?.name ?? '', 80)
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-2 text-sm" data-testid="ai-stands">
      {giver && (
        <span className="text-muted-foreground" dir="auto">
          {t('aiWork.stands.giver', "{name}'s AI", { name: giver })}
        </span>
      )}
      {look && (
        <span className="text-muted-foreground">
          {who
            ? t('aiWork.stands.looked', 'Kept as it is by {name}', { name: who })
            : t('aiWork.stands.lookedGone', 'Kept as it is')}{' '}
          <RelativeTime date={look.at} past />
        </span>
      )}
      {needsLook && (
        <KeepAnswerButton
          findingId={findingId}
          answerId={answerId}
          onDone={() => mutate(getTriageCacheKey(findingId))}
        />
      )}
    </div>
  )
}
