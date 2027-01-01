'use client'

/**
 * A clean look proposed to close this finding: say why in one sentence and
 * let who may close decide here (findings:verify; the API decides). Everyone
 * else reads who will.
 */

import { useEffect, useId, useRef, useState } from 'react'
import { CircleCheck } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { ReasonNeededHint, useReasonNeeded } from '@/components/ui/reason-needed'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'
import { usePermissions } from '@/context/permission-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import { formatRelative } from '@/lib/format-date'
import { Permission } from '@/lib/permissions'
import { mutate as globalMutate } from '@/lib/swr-mutate'
import { toDisplayText } from '@/lib/untrusted-text'
import { DetailCallout } from '@/features/shared/components/detail-sheet'
import { decideClosureProposals, refreshClosureReview } from '@/features/closure-review/api'
import { KeepOpenFields } from '@/features/closure-review/components/keep-open-fields'
import type { DismissReason } from '@/features/closure-review/types'
import { writeFindingStatus } from '../../api/triage-api'
import { findingVerificationKey } from '../../api/use-finding-verification'
import { useClosureProposal, type FindingClosureProposal } from '../../api/use-findings-api'

const DAY_MS = 24 * 60 * 60 * 1000

type Translate = ReturnType<typeof useTranslation>['t']

/** Why it can close, in one sentence. */
function closeReason(t: Translate, p: FindingClosureProposal): string {
  const looks = p.looks ?? 0
  switch (p.method) {
    case 'source_reported':
      return t('findings.closeBand.sourceReported', '{tool} reports it as fixed.', {
        tool: toDisplayText(p.tool, 60),
      })
    case 'ci_default_branch':
      if (looks > 1)
        return t(
          'findings.closeBand.branchLooks',
          'The last {looks} default branch scans did not find it.',
          { looks }
        )
      return t('findings.closeBand.branchLook', 'A default branch scan did not find it.')
    case 'retest_verified':
      return t('findings.closeBand.retest', 'A retest confirmed the fix.')
    case 'obsolete_asset':
      return t('findings.closeBand.retired', 'The asset is retired.')
    case 'claimed_fix_scan':
      return t('findings.closeBand.claimed', 'A fix was reported and a scan agrees.')
    default:
      if (looks > 1)
        return t('findings.closeBand.looks', 'The last {looks} scans did not find it.', { looks })
      if (looks === 1) return t('findings.closeBand.oneLook', 'The last scan did not find it.')
      return t('findings.closeBand.latest', 'The latest scan did not find it.')
  }
}

function cleanFor(t: Translate, since: string): string {
  const days = Math.max(0, Math.floor((Date.now() - new Date(since).getTime()) / DAY_MS))
  if (days === 0) return t('findings.closeBand.cleanToday', 'Clean for less than a day')
  if (days === 1) return t('findings.closeBand.cleanDay', 'Clean 1 day')
  return t('findings.closeBand.cleanDays', 'Clean {days} days', { days })
}

export function FindingCloseBand({
  findingId,
  status,
  onDecided,
}: {
  findingId: string
  /** The finding's status: a change reads the waiting close again. */
  status?: string
  /** Called after a decision or a reopen (the page refreshes the finding). */
  onDecided?: () => void
}) {
  const { t, locale } = useTranslation()
  const { hasPermission } = usePermissions()
  const { data, error, mutate } = useClosureProposal(findingId)
  const [keeping, setKeeping] = useState(false)
  const [busy, setBusy] = useState(false)
  const [reason, setReason] = useState<DismissReason>('still_present_manual_check')
  const [note, setNote] = useState('')
  const noteHintId = useId()
  const needed = useReasonNeeded(note)
  // Only "other" waits for a note.
  const noteNeeded = reason === 'other' ? needed : undefined

  const seenStatus = useRef(status)
  useEffect(() => {
    if (seenStatus.current === status) return
    seenStatus.current = status
    void mutate()
  }, [status, mutate])

  // A failed read claims nothing.
  const proposal = error ? null : data?.proposal
  if (!proposal) return null

  const refresh = async () => {
    await Promise.all([
      mutate(),
      globalMutate(findingVerificationKey(findingId)),
      refreshClosureReview(),
    ])
    onDecided?.()
  }

  const reopen = async () => {
    try {
      await writeFindingStatus(findingId, { status: 'confirmed' })
      toast.success(t('findings.closeBand.reopened', 'Finding reopened'))
      await refresh()
    } catch (err) {
      toast.error(getErrorMessage(err))
    }
  }

  const decide = async (decision: 'confirm' | 'dismiss') => {
    setBusy(true)
    try {
      // Exactly the proposal on screen: one replaced or seen again since is
      // skipped by the server and said here.
      const res = await decideClosureProposals(
        decision === 'confirm'
          ? { proposal_ids: [proposal.id], decision }
          : { proposal_ids: [proposal.id], decision, reason, note: note.trim() || undefined }
      )
      if (res.applied.length === 0) {
        toast.warning(
          t(
            'findings.closureReview.skipped',
            '{count} were not changed: seen again, changed by someone, or no longer yours to decide.',
            { count: 1 }
          )
        )
      } else if (decision === 'confirm') {
        toast.success(
          t('findings.closeBand.closed', 'Finding closed'),
          hasPermission(Permission.FindingsStatus)
            ? {
                action: {
                  label: t('findings.closeBand.reopen', 'Reopen'),
                  onClick: () => void reopen(),
                },
              }
            : undefined
        )
      } else {
        toast.success(t('findings.closeBand.kept', 'Finding kept open'))
      }
      setKeeping(false)
      setNote('')
      await refresh()
    } catch (err) {
      toast.error(getErrorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  const mayDecide = hasPermission(Permission.FindingsVerify)

  return (
    <>
      <DetailCallout
        tone="info"
        icon={CircleCheck}
        label={t('findings.closeBand.aria', 'Ready to close')}
        title={closeReason(t, proposal)}
        fill
      >
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div className="min-w-0">
            <p>
              {t('findings.closeBand.since', '{clean}, {tool}, last {when}', {
                clean: cleanFor(t, proposal.clean_since),
                tool: toDisplayText(proposal.tool, 60),
                when: formatRelative(proposal.evidence_at, '-', locale),
              })}
            </p>
            {proposal.came_back > 0 && (
              <p className="font-medium text-foreground">
                {proposal.came_back === 1
                  ? t('findings.closeBand.cameBackOnce', 'Came back once')
                  : t('findings.closeBand.cameBack', 'Came back {count} times', {
                      count: proposal.came_back,
                    })}
              </p>
            )}
            {!mayDecide && (
              <p>{t('findings.closeBand.whoCloses', 'An owner or administrator will close it.')}</p>
            )}
          </div>
          {mayDecide && (
            <div className="grid shrink-0 grid-cols-2 gap-2 sm:flex">
              <Button size="sm" variant="outline" disabled={busy} onClick={() => setKeeping(true)}>
                {t('findings.closureReview.keepOpen', 'Keep open')}
              </Button>
              <Button size="sm" disabled={busy} onClick={() => void decide('confirm')}>
                {t('findings.closeBand.close', 'Close')}
              </Button>
            </div>
          )}
        </div>
      </DetailCallout>
      <ConfirmDialog
        open={keeping}
        onOpenChange={setKeeping}
        title={t('findings.closeBand.keepTitle', 'Keep this finding open?')}
        desc={t('findings.closeBand.keepDesc', 'It stays open and your reason is kept.')}
        confirmText={t('findings.closureReview.keepOpen', 'Keep open')}
        handleConfirm={() => decide('dismiss')}
        disabled={!!noteNeeded}
      >
        <KeepOpenFields
          reason={reason}
          onReasonChange={setReason}
          note={note}
          onNoteChange={setNote}
        />
        <ReasonNeededHint id={noteHintId} reason={noteNeeded} />
      </ConfirmDialog>
    </>
  )
}
