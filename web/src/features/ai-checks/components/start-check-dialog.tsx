'use client'

/**
 * Gives findings to the AI: which ones, how far it may go and when it works.
 * Nothing is sent to the model here. The next page shows what the work will
 * take, and starts with a trial of 50.
 */
import { useState } from 'react'
import { useRouter } from 'next/navigation'
import { Loader2 } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { DialogSubmitError } from '@/components/ui/dialog-submit-error'
import { Label } from '@/components/ui/label'
import { FieldError } from '@/features/shared/components/forms/field-error'
import { useTranslation } from '@/context/i18n-provider'
import { formatNumber } from '@/lib/app-locale'
import { getErrorMessage } from '@/lib/api/error-handler'
import { formatTotal } from '@/features/shared/lib/capped-count'
import { createAICheck } from '../api/use-ai-checks'
import type { CheckLevel } from '../types'
import { HoursChoice, NIGHT, type HoursValue } from './hours-choice'
import { LevelChoice } from './level-choice'

/** The most findings one check takes; the server refuses more. */
export const AI_CHECK_MAX = 20_000

export type CheckSelection =
  | { kind: 'ids'; ids: string[] }
  | {
      kind: 'filter'
      filter: Record<string, string>
      total: number
      /** The list stopped counting at `total`: the server says when it is too many. */
      totalCapped?: boolean
    }

export function StartCheckDialog({
  open,
  onOpenChange,
  selection,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  selection: CheckSelection | null
}) {
  const { t } = useTranslation()
  const router = useRouter()
  const [level, setLevel] = useState<CheckLevel>('prepare')
  const [hours, setHours] = useState<HoursValue>('always')
  const [again, setAgain] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()

  const count = selection?.kind === 'ids' ? selection.ids.length : (selection?.total ?? 0)
  const countCapped = selection?.kind === 'filter' && selection.totalCapped === true
  const tooMany = count > AI_CHECK_MAX

  const close = (next: boolean) => {
    if (busy) return
    setError(undefined)
    onOpenChange(next)
  }

  const submit = async () => {
    if (!selection || count === 0 || tooMany || busy) return
    setBusy(true)
    setError(undefined)
    try {
      const created = await createAICheck({
        ...(selection.kind === 'ids'
          ? { finding_ids: selection.ids }
          : { filter: selection.filter }),
        level,
        ...(hours === 'night' ? { hours: NIGHT() } : {}),
        ...(again ? { again: true } : {}),
      })
      onOpenChange(false)
      router.push(`/ai-work/${encodeURIComponent(created.id)}`)
    } catch (err) {
      setError(getErrorMessage(err, t('aiWork.start.failed', 'The work could not be given')))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent size="md">
        <DialogHeader>
          <DialogTitle>{t('aiWork.start.title', 'Give work to the AI')}</DialogTitle>
          <DialogDescription>
            {countCapped
              ? t(
                  'aiWork.start.whatCapped',
                  'Are these findings real or false positives? At most {max} of {count} at a time.',
                  { count: formatTotal(count, true, t), max: formatNumber(AI_CHECK_MAX) }
                )
              : t(
                  'aiWork.start.what',
                  '{count, plural, one {Look at # finding: real or false positive?} other {Look at # findings: real or false positive?}}',
                  { count }
                )}
          </DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-4">
          <LevelChoice value={level} onChange={setLevel} />
          <HoursChoice value={hours} onChange={setHours} />
          <div className="flex items-center gap-2">
            <Checkbox
              id="ai-check-again"
              checked={again}
              onCheckedChange={(v) => setAgain(v === true)}
            />
            <Label htmlFor="ai-check-again" className="font-normal">
              {t('aiWork.start.again', 'Ask again about findings that already have an answer')}
            </Label>
          </div>
          <FieldError
            id="ai-check-too-many"
            error={
              tooMany
                ? t(
                    'aiWork.start.tooMany',
                    'At most {max, plural, one {# finding} other {# findings}} at a time. Narrow the filter first.',
                    { max: AI_CHECK_MAX }
                  )
                : null
            }
          />
        </DialogBody>
        <DialogSubmitError message={error} testId="ai-check-error" />
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => close(false)} disabled={busy}>
            {t('common.cancel', 'Cancel')}
          </Button>
          <Button
            type="button"
            onClick={() => void submit()}
            disabled={busy || tooMany || count === 0}
          >
            {busy && <Loader2 className="animate-spin" aria-hidden />}
            {t('aiWork.start.next', 'Next: cost and trial')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
