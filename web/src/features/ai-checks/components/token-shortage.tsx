'use client'

import { useTranslation } from '@/context/i18n-provider'
import { formatDate } from '@/lib/app-locale'
import type { AICheck } from '../types'

/** Said before anything is started: what the tokens lack, and who can change it. */
export function TokenShortage({ estimate }: { estimate: AICheck['estimate'] }) {
  const { t } = useTranslation()
  const month = estimate?.budget_short ?? 0
  const limit = estimate?.limit_short ?? 0
  if (month <= 0 && limit <= 0) return null
  return (
    <div
      className="space-y-1 rounded-lg border p-4 text-sm"
      role="status"
      data-testid="ai-check-short"
    >
      {month > 0 && (
        <>
          <p className="font-medium">
            {t(
              'aiWork.short.month',
              'Not enough for all: {count, plural, one {# token is} other {# tokens are}} missing this month.',
              { count: month }
            )}
          </p>
          <p className="text-muted-foreground">
            {estimate?.budget_own
              ? t(
                  'aiWork.short.raiseOwn',
                  'This is your organization’s own limit. It can be changed in Settings > AI.'
                )
              : t(
                  'aiWork.short.raise',
                  'An administrator of the platform can raise the budget.'
                )}{' '}
            {estimate?.budget_renews_at
              ? t(
                  'aiWork.short.until',
                  'Otherwise the AI stops when it is used up and goes on by itself on {date}.',
                  { date: formatDate(estimate.budget_renews_at) }
                )
              : t(
                  'aiWork.short.nextMonth',
                  'Otherwise the AI stops when it is used up and goes on by itself next month.'
                )}
          </p>
        </>
      )}
      {limit > 0 && (
        <p className="font-medium">
          {t(
            'aiWork.short.limit',
            'The limit of this work is {count, plural, one {# token} other {# tokens}} too low for all of it.',
            { count: limit }
          )}
        </p>
      )}
    </div>
  )
}
