'use client'

import { Clock, TriangleAlert } from 'lucide-react'

import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { useTranslation } from '@/context/i18n-provider'
import { useNow } from '@/hooks/use-now'
import { formatLockedUntil } from '@/lib/api/locked-until'
import { RelativeTime } from '@/features/shared/components/relative-time'
import type { CheckNotice } from '../lib/check-view'
import { noticeText } from '../lib/notice-text'

/** Why the work stands still or is slow, and what happens next. */
export function CheckNoticeBand({ notice }: { notice: CheckNotice }) {
  const { t } = useTranslation()
  const { title, text } = noticeText(t, notice.reason)
  const now = useNow(30_000)
  // A time that has passed (paused, outside the hours, no budget) says nothing.
  const next =
    notice.next && Date.parse(notice.next) > now ? formatLockedUntil(notice.next) : undefined
  const Icon = notice.waits ? Clock : TriangleAlert
  return (
    <Alert data-testid="ai-check-notice" data-reason={notice.reason}>
      <Icon aria-hidden />
      <AlertTitle>{title}</AlertTitle>
      <AlertDescription>
        <p>{text}</p>
        {next && (
          <p>
            {notice.reason === 'outside_hours'
              ? t('aiWork.notice.goesOn', 'It goes on by itself at {time}.', { time: next })
              : t('aiWork.notice.next', 'Next try at {time}.', { time: next })}
          </p>
        )}
        {notice.since && <RelativeTime date={notice.since} past className="text-xs" />}
      </AlertDescription>
    </Alert>
  )
}
