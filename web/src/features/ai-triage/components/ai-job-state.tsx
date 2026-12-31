'use client'

/**
 * Where a piece of AI work stands, in words. Only what the server told is
 * shown: no place, no time and no reason it did not give.
 */

import type { ReactNode } from 'react'
import { Loader2, Clock, PauseCircle, AlertCircle, CircleDashed } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { RelativeTime } from '@/features/shared/components/relative-time'
import { cn } from '@/lib/utils'
import { triageFailureMessage } from '../lib/messages'

export interface AiJobStateProps {
  /** waiting, on_hold, working or no_answer; another word is shown neutrally. */
  state: string
  /** Why it is on hold: paused, budget_exhausted, own_limit_reached or provider_away. */
  waitReason?: string
  /** Runs of the organization that go before it. */
  ahead?: number
  /** Rough seconds until the answer. */
  aboutSeconds?: number
  /** Why there is no answer. */
  errorCode?: string
  since?: string
  /** A second line and the acts that are possible. */
  children?: ReactNode
  className?: string
}

const ICONS = { waiting: Clock, on_hold: PauseCircle, working: Loader2, no_answer: AlertCircle }

export function AiJobState({
  state,
  waitReason,
  ahead,
  aboutSeconds,
  errorCode,
  since,
  children,
  className,
}: AiJobStateProps) {
  const { t } = useTranslation()
  const words: Record<string, string> = {
    waiting: t('findings.aiTriage.job.waiting', 'Waiting its turn'),
    on_hold: t('findings.aiTriage.job.onHold', 'On hold'),
    working: t('findings.aiTriage.job.working', 'Working'),
    no_answer: t('findings.aiTriage.job.noAnswer', 'No answer'),
  }
  const reasons: Record<string, string> = {
    paused: t('findings.aiTriage.job.reason.paused', 'AI work is paused.'),
    budget_exhausted: t(
      'findings.aiTriage.job.reason.budget',
      'The tokens for this month are used up.'
    ),
    own_limit_reached: t(
      'findings.aiTriage.job.reason.ownLimit',
      'Your organization’s own monthly AI limit is used up. It can be changed in Settings > AI.'
    ),
    no_ai_access: t(
      'findings.aiTriage.job.reason.noAccess',
      'Nobody who asked for it can use AI now.'
    ),
    provider_away: t('findings.aiTriage.job.reason.providerAway', 'The AI model does not answer.'),
  }
  const Icon = Object.hasOwn(ICONS, state) ? ICONS[state as keyof typeof ICONS] : CircleDashed
  const why =
    state === 'no_answer'
      ? triageFailureMessage(t, errorCode)
      : waitReason && Object.hasOwn(reasons, waitReason)
        ? reasons[waitReason]
        : undefined

  return (
    <div className={cn('space-y-1 text-sm', className)} data-testid="ai-job-state">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span role="status" className="flex items-center gap-1.5 font-medium">
          <Icon
            className={cn('h-4 w-4', state === 'working' && 'motion-safe:animate-spin')}
            aria-hidden
          />
          {Object.hasOwn(words, state) ? words[state] : t('findings.aiTriage.job.other', 'AI work')}
        </span>
        {ahead !== undefined && ahead > 0 && (
          <span className="text-muted-foreground">
            {t('findings.aiTriage.job.ahead', '{count} ahead', { count: ahead })}
          </span>
        )}
        {aboutSeconds !== undefined && aboutSeconds > 0 && (
          <span className="text-muted-foreground">
            {t(
              'findings.aiTriage.job.about',
              'about {count, plural, one {# minute} other {# minutes}}',
              { count: Math.max(1, Math.round(aboutSeconds / 60)) }
            )}
          </span>
        )}
        {since && <RelativeTime date={since} past className="text-muted-foreground" />}
      </div>
      {why && <p className="text-muted-foreground">{why}</p>}
      {children}
    </div>
  )
}
