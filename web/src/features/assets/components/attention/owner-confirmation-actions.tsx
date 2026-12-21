'use client'

/**
 * Needs attention › Owner not confirmed: the two answers in the bulk bar, for
 * every reader. "Yes, mine" confirms; "Not mine" asks for an optional note
 * first and tells the administrators. Neither removes an owner (the API
 * checks who may answer and keeps the asset's owners as they are).
 */

import { useState, type ReactNode } from 'react'
import { Check, X } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import { answerOwnerConfirmation } from '../../api/owner-confirmation-api'
import { OWNER_ANSWER_NOTE_MAX, type OwnerAnswer } from '../../lib/owner-confirmation'

export function useOwnerConfirmationActions({
  ids,
  onDone,
}: {
  ids: string[]
  /** After an answer was stored (refetch, clear the selection, re-read the counts). */
  onDone: () => void
}): {
  actions: ReactNode
  dialogs: ReactNode
  answer: (a: OwnerAnswer, note?: string) => Promise<void>
} {
  const { t } = useTranslation()
  const [asking, setAsking] = useState(false)
  const [busy, setBusy] = useState(false)

  const answer = async (a: OwnerAnswer, note?: string) => {
    if (ids.length === 0 || busy) return
    setBusy(true)
    try {
      const res = await answerOwnerConfirmation(ids, a, note)
      if (res.answered > 0)
        toast.success(
          t(
            a === 'mine' ? 'assets.ownerConfirm.doneMine' : 'assets.ownerConfirm.doneNotMine',
            a === 'mine'
              ? '{count, plural, one {Confirmed 1 asset} other {Confirmed # assets}}'
              : '{count, plural, one {Told the administrators about 1 asset} other {Told the administrators about # assets}}',
            { count: res.answered }
          )
        )
      if (res.skipped > 0)
        toast.warning(
          t(
            'assets.ownerConfirm.skipped',
            '{count, plural, one {1 asset left out: it is not yours to answer} other {# assets left out: they are not yours to answer}}',
            { count: res.skipped }
          )
        )
      onDone()
    } catch (e) {
      // The API's own message (for example "not yours to answer").
      toast.error(getErrorMessage(e, t('assets.ownerConfirm.failed', 'Could not save the answer')))
    } finally {
      setBusy(false)
    }
  }

  const mine = t('assets.ownerConfirm.mine', 'Yes, mine')
  const notMine = t('assets.ownerConfirm.notMine', 'Not mine')
  const actions = (
    <>
      <Button
        variant="ghost"
        size="sm"
        disabled={busy}
        onClick={() => void answer('mine')}
        data-testid="owner-answer-mine"
      >
        <Check className="h-4 w-4 sm:me-2" aria-hidden />
        <span>{mine}</span>
      </Button>
      <Button
        variant="ghost"
        size="sm"
        disabled={busy}
        onClick={() => setAsking(true)}
        data-testid="owner-answer-not-mine"
      >
        <X className="h-4 w-4 sm:me-2" aria-hidden />
        <span>{notMine}</span>
      </Button>
    </>
  )

  const dialogs = (
    <ConfirmDialog
      open={asking}
      onOpenChange={setAsking}
      title={t(
        'assets.ownerConfirm.notMineTitle',
        '{count, plural, one {This asset is not yours?} other {These # assets are not yours?}}',
        { count: ids.length }
      )}
      desc={t(
        'assets.ownerConfirm.notMineDesc',
        'They stay the owner until an administrator changes it.'
      )}
      confirmText={notMine}
      isLoading={busy}
      reason={{
        maxLength: OWNER_ANSWER_NOTE_MAX,
        label: t('assets.ownerConfirm.noteLabel', 'Note (optional)'),
      }}
      handleConfirm={async (note) => {
        await answer('not_mine', note)
        setAsking(false)
      }}
    />
  )

  return { actions, dialogs, answer }
}
