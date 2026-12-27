'use client'

/**
 * The AI's open work on one finding: where it stands, and the one act that is
 * possible, taking the request back while it waits; else where a large AI work
 * stands with it. Nothing without open work.
 *
 * Each notice sits in a plain block: the finding page's section list draws its
 * rules and padding on its direct children.
 */

import { useState } from 'react'
import { Clock, Loader2, PauseCircle } from 'lucide-react'
import { toast } from 'sonner'
import Link from '@/components/link'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { usePermissionsSafe } from '@/context/permission-provider'
import { Permission } from '@/lib/permissions/constants'
import { del } from '@/lib/api/client'
import { RelativeTime } from '@/features/shared/components/relative-time'
import { useFindingInCheck } from '../hooks/use-finding-in-check'
import { isOpenRun, useLiveTriage } from '../hooks/use-live-triage'
import { AiJobState } from './ai-job-state'

type Said = { title: string; text: string }

/** A large work on one finding: who waits, and whether somebody has to act. */
const IN_WORK: Record<string, Said> = {
  waiting: { title: 'AI is waiting its turn', text: 'Nothing to do. It is asked by itself.' },
  working: { title: 'AI is looking at this finding', text: 'Nothing to do.' },
  model_away: {
    title: 'AI is waiting: the model does not answer',
    text: 'Nothing to do. It goes on by itself when the model answers again.',
  },
  provider: {
    title: 'AI is waiting: the AI provider refuses requests',
    text: 'An administrator has to correct the AI settings. Administrators have been told.',
  },
  budget: {
    title: 'AI is waiting: the monthly AI limit is used up',
    text: 'Nothing to do. It goes on next month, or sooner when the platform administrator raises the limit.',
  },
  limit: {
    title: 'AI has stopped: the work reached its cost limit',
    text: 'Somebody has to raise the limit of the work, or end it.',
  },
  person: {
    title: 'AI is paused: a person paused the work',
    text: 'Somebody has to continue the work.',
  },
  stopped: {
    title: 'AI has stopped: the work needs a person',
    text: 'Somebody has to open the work and decide how it goes on.',
  },
}
const ICONS = { waiting: Clock, working: Loader2, on_hold: PauseCircle }

export function FindingAiJob({ findingId, className }: { findingId: string; className?: string }) {
  const { t } = useTranslation()
  const { hasPermission } = usePermissionsSafe()
  const { data, mutate } = useLiveTriage(findingId)
  const inCheck = useFindingInCheck(findingId)
  const [busy, setBusy] = useState(false)

  if (!data || !isOpenRun(data.status)) {
    const state = inCheck?.state
    if (!inCheck || !state) return null
    // A reason without words of its own is a stop somebody has to look at.
    const key =
      state !== 'on_hold'
        ? state
        : inCheck.reason && Object.hasOwn(IN_WORK, inCheck.reason)
          ? inCheck.reason
          : 'stopped'
    const Icon = ICONS[state]
    return (
      <div className={className}>
        <Alert data-testid="ai-job-state">
          <Icon aria-hidden />
          <AlertTitle>
            {t(`findings.aiTriage.job.work.${key}.title`, IN_WORK[key].title)}
          </AlertTitle>
          <AlertDescription>
            <p>{t(`findings.aiTriage.job.work.${key}.text`, IN_WORK[key].text)}</p>
            <p className="text-muted-foreground flex flex-wrap items-center gap-x-3">
              <span>{t('findings.aiTriage.job.inWork', 'Part of a large AI work.')}</span>
              {inCheck.since && <RelativeTime date={inCheck.since} past />}
              {inCheck.check_id && hasPermission(Permission.AITriageRead) && (
                <Link
                  href={`/ai-work/${encodeURIComponent(inCheck.check_id)}`}
                  className="underline"
                >
                  {t('findings.aiTriage.job.openWork', 'Open the work')}
                </Link>
              )}
            </p>
          </AlertDescription>
        </Alert>
      </div>
    )
  }
  const waiting = data.waiting
  const running = data.status === 'processing'
  const state = waiting?.reason ? 'on_hold' : running ? 'working' : 'waiting'
  const mayTakeBack = !running && waiting?.mine && hasPermission(Permission.AITriageTrigger)

  const takeBack = async () => {
    setBusy(true)
    try {
      await del(`/api/v1/findings/${findingId}/ai-triage/request`)
    } catch {
      toast.error(
        t(
          'findings.aiTriage.job.takeBackFailed',
          'Not taken back. The question may have been sent already.'
        )
      )
    } finally {
      await mutate()
      setBusy(false)
    }
  }

  return (
    <div className={className}>
      <Alert>
        <AlertDescription>
          <AiJobState
            state={state}
            waitReason={waiting?.reason}
            ahead={waiting?.ahead}
            aboutSeconds={waiting?.aboutSeconds}
            since={data.createdAt}
          >
            <div className="flex flex-wrap items-center gap-3">
              <span className="text-muted-foreground">
                {t('findings.aiTriage.job.canLeave', 'You can leave this page.')}
              </span>
              {mayTakeBack && (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={busy}
                  onClick={takeBack}
                >
                  {t('findings.aiTriage.job.takeBack', 'Take back')}
                </Button>
              )}
            </div>
          </AiJobState>
        </AlertDescription>
      </Alert>
    </div>
  )
}
