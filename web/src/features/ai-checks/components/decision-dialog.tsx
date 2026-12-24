'use client'

/**
 * One decision about a group, one reason of it, or one finding. The server
 * says first what would happen; the decision then holds for exactly those
 * findings, or is refused when they have changed.
 */
import { useCallback, useEffect, useRef, useState } from 'react'
import { Loader2 } from 'lucide-react'

import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogForm,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { DialogSubmitError } from '@/components/ui/dialog-submit-error'
import { Label } from '@/components/ui/label'
import { ReasonNeededHint, useReasonNeeded } from '@/components/ui/reason-needed'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Textarea } from '@/components/ui/textarea'
import { useTranslation } from '@/context/i18n-provider'
import { readLastReason, writeLastReason } from '@/features/findings/lib/approval-note'
import { closureReasonLabel, PERSON_CLOSURE_REASONS } from '@/features/findings/lib/closure'
import { getErrorMessage } from '@/lib/api/error-handler'
import { applyDecision, previewDecision } from '../api/use-ai-checks'
import { previewSentences } from '../lib/outcome'
import type { Choice, Decision, DecisionPreview } from '../types'

const REASONS = PERSON_CLOSURE_REASONS.false_positive ?? []

/** What the person has read; any other number means they decide on something else. */
const COUNTS = [
  'decide_now',
  'to_approval',
  'not_allowed',
  'changed',
  'one_by_one',
  'remaining',
] as const

export interface DecisionTarget {
  checkId: string
  groupKey: string
  choice: Choice
  /** One reason of the group. */
  reason?: string
  /** One finding of the group. */
  findingId?: string
}

export function DecisionDialog({
  target,
  onClose,
  onDecided,
}: {
  target: DecisionTarget
  onClose: () => void
  onDecided: (decision: Decision) => void
}) {
  const { t } = useTranslation()
  const { checkId, groupKey, choice, reason, findingId } = target
  const dismisses = choice === 'false_positive'
  const [closureReason, setClosureReason] = useState(() =>
    dismisses ? readLastReason('false_positive') || REASONS[0] : ''
  )
  const [note, setNote] = useState('')
  const [preview, setPreview] = useState<DecisionPreview | null>(null)
  const [error, setError] = useState<string>()
  const [saving, setSaving] = useState(false)
  // Set at once, before the button can show it: a second Enter sends nothing.
  const sending = useRef(false)

  const order = useCallback(
    () => ({
      choice,
      ...(reason ? { reason } : {}),
      ...(findingId ? { finding_id: findingId } : {}),
      ...(dismisses ? { closure_reason: closureReason } : {}),
    }),
    [choice, reason, findingId, dismisses, closureReason]
  )

  useEffect(() => {
    let live = true
    setPreview(null)
    setError(undefined)
    previewDecision(checkId, groupKey, order()).then(
      (p) => live && setPreview(p),
      (err) =>
        live &&
        setError(getErrorMessage(err, t('aiWork.decide.failed', 'The decision was not saved')))
    )
    return () => {
      live = false
    }
  }, [checkId, groupKey, order, t])

  const total = (preview?.decide_now ?? 0) + (preview?.to_approval ?? 0)
  // Zero findings need no reason and no button that says "0".
  const nothing = !!preview && total === 0
  const least = Math.max(1, preview?.note_min_length ?? 1)
  const noteNeeded = useReasonNeeded(note, least)

  const submit = async () => {
    if (!preview?.token || total === 0 || noteNeeded || sending.current) return
    sending.current = true
    setSaving(true)
    setError(undefined)
    try {
      // A token holds for one order, note included, so the last preview has the note.
      const full = { ...order(), note: note.trim() }
      const fresh = await previewDecision(checkId, groupKey, full)
      if (COUNTS.some((c) => fresh[c] !== preview[c])) {
        setPreview(fresh)
        setError(
          t('aiWork.decide.changed', 'The findings have changed. Look at the numbers again.')
        )
        return
      }
      const done = await applyDecision(checkId, groupKey, { ...full, token: fresh.token })
      if (dismisses) writeLastReason('false_positive', closureReason)
      onDecided(done)
    } catch (err) {
      setError(getErrorMessage(err, t('aiWork.decide.failed', 'The decision was not saved')))
    } finally {
      sending.current = false
      setSaving(false)
    }
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !saving && onClose()}>
      <DialogContent size="md">
        <DialogHeader>
          <DialogTitle>
            {dismisses
              ? t('aiWork.decide.falseTitle', 'Mark as false positive')
              : t('aiWork.decide.realTitle', 'Confirm as real')}
          </DialogTitle>
          <DialogDescription>
            {t('aiWork.decide.byYou', 'The decision carries your name.')}
          </DialogDescription>
        </DialogHeader>
        <DialogForm
          onSubmit={(e) => {
            e.preventDefault()
            void submit()
          }}
        >
          <DialogBody className="space-y-4">
            <div aria-live="polite" className="min-h-10 text-sm" data-testid="ai-check-preview">
              {preview ? (
                <ul className="space-y-1">
                  {previewSentences(t, preview, choice).map((s) => (
                    <li key={s}>{s}</li>
                  ))}
                </ul>
              ) : (
                !error && (
                  <span className="text-muted-foreground">
                    {t('aiWork.decide.counting', 'Counting what will happen')}
                  </span>
                )
              )}
            </div>
            {/* The rules can allow it for another reason. */}
            {dismisses && (!nothing || preview.not_allowed > 0) && (
              <div className="space-y-2">
                <Label htmlFor="ai-check-closure">
                  {t('aiWork.decide.why', 'Why it is false')}
                </Label>
                <Select value={closureReason} onValueChange={setClosureReason}>
                  <SelectTrigger id="ai-check-closure" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {REASONS.map((r) => (
                      <SelectItem key={r} value={r}>
                        {closureReasonLabel(t, r)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            )}
            {!nothing && (
              <div className="space-y-2">
                <Label htmlFor="ai-check-note">{t('aiWork.decide.note', 'Your reason')}</Label>
                <Textarea
                  id="ai-check-note"
                  rows={3}
                  maxLength={2000}
                  aria-required="true"
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                  aria-describedby={noteNeeded ? 'ai-check-note-needed' : undefined}
                />
                <ReasonNeededHint id="ai-check-note-needed" reason={noteNeeded} />
              </div>
            )}
          </DialogBody>
          <DialogSubmitError message={error} testId="ai-check-decide-error" />
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose} disabled={saving}>
              {nothing ? t('common.close', 'Close') : t('common.cancel', 'Cancel')}
            </Button>
            {!nothing && (
              <Button
                type="submit"
                disabled={saving || !preview?.token || !!noteNeeded}
                aria-describedby={noteNeeded ? 'ai-check-note-needed' : undefined}
              >
                {saving && <Loader2 className="animate-spin" aria-hidden />}
                {dismisses
                  ? t('aiWork.decide.false', 'Mark {count} as false positive', { count: total })
                  : t('aiWork.decide.real', 'Confirm {count} as real', { count: total })}
              </Button>
            )}
          </DialogFooter>
        </DialogForm>
      </DialogContent>
    </Dialog>
  )
}
