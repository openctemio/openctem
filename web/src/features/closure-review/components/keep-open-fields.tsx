'use client'

import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useTranslation } from '@/context/i18n-provider'

import { DISMISS_REASON_LABEL, DISMISS_REASONS, type DismissReason } from '../types'

/** Why a finding stays open: a reason and a note (required for "Other"). */
export function KeepOpenFields({
  reason,
  onReasonChange,
  note,
  onNoteChange,
}: {
  reason: DismissReason
  onReasonChange: (reason: DismissReason) => void
  note: string
  onNoteChange: (note: string) => void
}) {
  const { t } = useTranslation()
  return (
    <div className="grid gap-3">
      <div className="grid gap-1.5">
        <Label htmlFor="closure-keep-reason">{t('findings.closureReview.reason', 'Reason')}</Label>
        <Select value={reason} onValueChange={(v) => onReasonChange(v as DismissReason)}>
          <SelectTrigger id="closure-keep-reason">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {DISMISS_REASONS.map((r) => (
              <SelectItem key={r} value={r}>
                {t(`findings.closureReview.reasons.${r}`, DISMISS_REASON_LABEL[r])}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      <div className="grid gap-1.5">
        <Label htmlFor="closure-keep-note">
          {reason === 'other'
            ? t('findings.closureReview.noteRequired', 'Note (required)')
            : t('findings.closureReview.note', 'Note (optional)')}
        </Label>
        <Textarea
          id="closure-keep-note"
          value={note}
          maxLength={1000}
          onChange={(e) => onNoteChange(e.target.value)}
        />
      </div>
    </div>
  )
}
