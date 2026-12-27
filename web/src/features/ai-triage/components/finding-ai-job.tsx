'use client'

/**
 * The AI's open work on one finding: where it stands, and the one act that is
 * possible, taking the request back while it waits; else where a large AI work
 * stands with it. Nothing without open work.
 */

import { useState } from 'react'
import { toast } from 'sonner'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { usePermissionsSafe } from '@/context/permission-provider'
import { Permission } from '@/lib/permissions/constants'
import { del } from '@/lib/api/client'
import { cn } from '@/lib/utils'
import { useFindingInCheck } from '../hooks/use-finding-in-check'
import { isOpenRun, useLiveTriage } from '../hooks/use-live-triage'
import { AiJobState } from './ai-job-state'

/** The stops of a large work, in the words of one finding's job. */
const WAIT_REASON: Record<string, string> = {
  person: 'paused',
  budget: 'budget_exhausted',
  limit: 'budget_exhausted',
  provider: 'provider_away',
  model_away: 'provider_away',
}

export function FindingAiJob({ findingId, className }: { findingId: string; className?: string }) {
  const { t } = useTranslation()
  const { hasPermission } = usePermissionsSafe()
  const { data, mutate } = useLiveTriage(findingId)
  const inCheck = useFindingInCheck(findingId)
  const [busy, setBusy] = useState(false)

  if (!data || !isOpenRun(data.status)) {
    if (!inCheck?.state) return null
    return (
      <AiJobState
        state={inCheck.state}
        waitReason={inCheck.reason ? WAIT_REASON[inCheck.reason] : undefined}
        since={inCheck.since}
        className={cn('rounded-md bg-muted/50 p-3', className)}
      >
        <div className="text-muted-foreground flex flex-wrap items-center gap-3">
          <span>{t('findings.aiTriage.job.inWork', 'Part of a large AI work.')}</span>
          {inCheck.check_id && hasPermission(Permission.AITriageRead) && (
            <Link href={`/ai-work/${encodeURIComponent(inCheck.check_id)}`} className="underline">
              {t('findings.aiTriage.job.openWork', 'Open the work')}
            </Link>
          )}
        </div>
      </AiJobState>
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
    <AiJobState
      state={state}
      waitReason={waiting?.reason}
      ahead={waiting?.ahead}
      aboutSeconds={waiting?.aboutSeconds}
      since={data.createdAt}
      className={cn('rounded-md bg-muted/50 p-3', className)}
    >
      <div className="flex flex-wrap items-center gap-3">
        <span className="text-muted-foreground">
          {t('findings.aiTriage.job.canLeave', 'You can leave this page.')}
        </span>
        {mayTakeBack && (
          <Button type="button" size="sm" variant="outline" disabled={busy} onClick={takeBack}>
            {t('findings.aiTriage.job.takeBack', 'Take back')}
          </Button>
        )}
      </div>
    </AiJobState>
  )
}
