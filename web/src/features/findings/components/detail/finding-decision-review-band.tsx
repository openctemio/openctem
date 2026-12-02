'use client'

/**
 * "Needs a second look": a decided finding (not a real issue, accepted risk,
 * duplicate) whose decision may no longer hold, because something changed
 * since (the code around it, a re-check, the risk). Everyone who may read the
 * finding sees why, in plain words. A holder of findings:approve keeps the
 * decision with a note ("Keep decision"): the flags clear and the decision
 * stays; to change the decision they use the status as usual. The API decides
 * who may keep it (the person who asked for a decision two people approved
 * cannot keep it alone).
 */

import { useState } from 'react'
import { Eye } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'
import { usePermissions } from '@/context/permission-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import { formatRelative } from '@/lib/format-date'
import { Permission } from '@/lib/permissions'
import { DetailCallout } from '@/features/shared/components/detail-sheet'
import {
  keepFindingDecision,
  useFindingDecisionReviews,
  type DecisionReview,
} from '../../api/use-findings-api'

/** Bounds of the note, as the API checks them. */
const NOTE_MIN = 10
const NOTE_MAX = 2000

type T = (key: string, fallback: string, vars?: Record<string, string | number>) => string

/** Why a decision may no longer hold, in plain words. */
export function decisionReviewReason(t: T, reason: string): string {
  switch (reason) {
    case 'taint_source_changed':
      return t(
        'findings.decisionReview.reason.taintSource',
        'The place the data comes from changed.'
      )
    case 'ioc_match':
      return t('findings.decisionReview.reason.ioc', 'It matched a known sign of attack.')
    case 'material_change_single_person':
      return t(
        'findings.decisionReview.reason.riskierAlone',
        'It became riskier since one person decided it.'
      )
    case 'material_change':
      return t('findings.decisionReview.reason.riskier', 'It became riskier since the decision.')
    case 'material_change_accepted':
      return t(
        'findings.decisionReview.reason.riskierAccepted',
        'It became riskier since the risk was accepted.'
      )
    case 'proof_contradicts':
      return t(
        'findings.decisionReview.reason.proof',
        'A re-check showed it is real, or its secret still works.'
      )
    case 'acceptance_exceeds_cap':
      return t(
        'findings.decisionReview.reason.tooLong',
        'The accepted risk runs longer than its priority allows.'
      )
    case 'second_look_sample':
      return t('findings.decisionReview.reason.sample', 'Picked for a routine second look.')
    default:
      return t('findings.decisionReview.reason.other', 'Something changed since the decision.')
  }
}

function bandTitle(t: T, status: DecisionReview['decision_status']): string {
  switch (status) {
    case 'accepted':
      return t('findings.decisionReview.title.accepted', 'Accepted risk: needs a second look')
    case 'duplicate':
      return t('findings.decisionReview.title.duplicate', 'Marked a duplicate: needs a second look')
    default:
      return t(
        'findings.decisionReview.title.notReal',
        'Marked not a real issue: needs a second look'
      )
  }
}

export function FindingDecisionReviewBand({
  findingId,
  onKept,
}: {
  findingId: string
  /** Called after the decision was kept (the page refreshes the finding). */
  onKept?: () => void
}) {
  const { t } = useTranslation()
  const { hasPermission } = usePermissions()
  const { data, mutate } = useFindingDecisionReviews(findingId)
  const [open, setOpen] = useState(false)
  const items = data?.items ?? []
  if (items.length === 0) return null

  const canKeep = hasPermission(Permission.FindingsApprove)
  const status = items[0].decision_status
  const keep = async (note?: string) => {
    try {
      await keepFindingDecision(findingId, note ?? '')
      toast.success(t('findings.decisionReview.kept', 'Decision kept'))
      setOpen(false)
      await mutate()
      onKept?.()
    } catch (err) {
      toast.error(
        getErrorMessage(err, t('findings.decisionReview.keepFailed', 'Could not keep the decision'))
      )
    }
  }

  return (
    <>
      <DetailCallout
        tone="warning"
        icon={Eye}
        label={t('findings.decisionReview.aria', 'Decision needs a second look')}
        title={bandTitle(t, status)}
        actions={
          canKeep ? (
            <Button size="sm" variant="outline" onClick={() => setOpen(true)}>
              {status === 'false_positive'
                ? t('findings.decisionReview.keepNotReal', 'Still not a real issue')
                : t('findings.decisionReview.keep', 'Keep decision')}
            </Button>
          ) : undefined
        }
      >
        <ul className="space-y-0.5" data-testid="decision-review-reasons">
          {items.map((r) => (
            <li key={r.reason}>
              {decisionReviewReason(t, r.reason)}{' '}
              <span className="text-muted-foreground">({formatRelative(r.raised_at)})</span>
            </li>
          ))}
        </ul>
      </DetailCallout>
      <ConfirmDialog
        open={open}
        onOpenChange={setOpen}
        title={t('findings.decisionReview.dialogTitle', 'Keep this decision?')}
        desc={t(
          'findings.decisionReview.dialogDesc',
          'The flag clears and the decision stays. Say why it still holds: the note goes on the timeline.'
        )}
        confirmText={t('findings.decisionReview.keep', 'Keep decision')}
        handleConfirm={keep}
        reason={{
          required: true,
          minLength: NOTE_MIN,
          maxLength: NOTE_MAX,
          label: t('findings.decisionReview.noteLabel', 'Why it still holds'),
          placeholder: t(
            'findings.decisionReview.notePlaceholder',
            'For example: the new code still only passes a fixed value'
          ),
        }}
      />
    </>
  )
}
