'use client'

/**
 * "Keep it as it is": the person has read the answer and the finding stays. No
 * question before it: nothing on the finding changes, and it stays readable who
 * did it.
 */
import { useState } from 'react'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import { useCanMutate } from '@/lib/permissions'
import { keepAnswer } from '../api/keep-answer'

export function KeepAnswerButton({
  findingId,
  answerId,
  title,
  onDone,
}: {
  findingId: string
  answerId: string
  /** The finding's name, for a list with many such buttons. */
  title?: string
  /** Reads again what the look changes; also after a refusal. */
  onDone: () => unknown
}) {
  const { t } = useTranslation()
  const mayKeep = useCanMutate('PUT /api/v1/findings/{id}/ai-triage/look')
  const [busy, setBusy] = useState(false)
  if (!mayKeep) return null

  const keep = async () => {
    setBusy(true)
    try {
      await keepAnswer(findingId, answerId)
      toast.success(t('aiWork.keep.done', 'Kept as it is'))
    } catch (err) {
      toast.error(getErrorMessage(err, t('aiWork.keep.failed', 'Could not keep it')))
    } finally {
      await onDone()
      setBusy(false)
    }
  }
  const text = t('aiWork.keep.action', 'Keep it as it is')
  return (
    <Button
      type="button"
      size="sm"
      variant="outline"
      disabled={busy}
      aria-label={title ? `${text}: ${title}` : undefined}
      onClick={(e) => {
        e.stopPropagation()
        void keep()
      }}
    >
      {text}
    </Button>
  )
}
