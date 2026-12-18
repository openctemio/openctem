'use client'

/**
 * A dialog that asks for a reason and sends one decision that needs the
 * person's own re-verification (an owner approving their own request).
 *
 * It does not collect a code: when the API wants proof it is the caller it
 * answers 403 STEP_UP_REQUIRED, the shared client opens the one
 * re-verification dialog (passkey, security key, authenticator code or
 * password, whichever the person has) and sends the request again; the same
 * dialog the scan window override uses. Nothing here is trusted by the API.
 */

import { useState, type FormEvent, type ReactNode } from 'react'
import { Loader2, ShieldCheck } from 'lucide-react'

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
import { Textarea } from '@/components/ui/textarea'
import { useTranslation } from '@/context/i18n-provider'

interface ReasonConfirmDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  title: string
  description: ReactNode
  /** Label of the reason field. */
  reasonLabel: string
  maxLength?: number
  submitLabel: string
  /** Sends the decision with the trimmed reason; throws on refusal. */
  onSubmit: (reason: string) => Promise<void>
  /** The message shown in the dialog for a refusal. */
  errorMessage: (err: unknown) => string
  /** Extra explanation under the description (what is recorded, who is told). */
  children?: ReactNode
}

export function ReasonConfirmDialog({
  open,
  onOpenChange,
  title,
  description,
  reasonLabel,
  maxLength = 1000,
  submitLabel,
  onSubmit,
  errorMessage,
  children,
}: ReasonConfirmDialogProps) {
  const { t } = useTranslation()
  const [reason, setReason] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const reasonNeeded = useReasonNeeded(reason)

  const close = (next: boolean) => {
    if (saving) return
    if (!next) {
      setReason('')
      setError(null)
    }
    onOpenChange(next)
  }

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (!reason.trim() || saving) return
    setSaving(true)
    setError(null)
    try {
      // A session that has not re-verified recently gets the shared
      // re-verification dialog from the client, then this request again.
      await onSubmit(reason.trim())
      setReason('')
    } catch (err) {
      setError(errorMessage(err))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent size="md">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        <DialogForm onSubmit={(e) => void submit(e)}>
          <DialogBody className="space-y-4">
            {children}
            <div className="space-y-2">
              <Label htmlFor="reason-confirm-reason">{reasonLabel}</Label>
              <Textarea
                id="reason-confirm-reason"
                rows={3}
                maxLength={maxLength}
                aria-required="true"
                autoFocus
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                aria-describedby={reasonNeeded ? 'reason-confirm-needed' : undefined}
              />
              <ReasonNeededHint id="reason-confirm-needed" reason={reasonNeeded} />
            </div>
            <p className="text-muted-foreground text-xs">
              {t(
                'components.reasonConfirm.reverifyHint',
                'You confirm it is you first, with any way you sign in: a passkey or security key, a code from your authenticator app, or your password.'
              )}
            </p>
          </DialogBody>
          <DialogSubmitError message={error ?? undefined} testId="reason-confirm-error" />
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => close(false)} disabled={saving}>
              {t('common.cancel', 'Cancel')}
            </Button>
            <Button
              type="submit"
              disabled={saving || !!reasonNeeded}
              aria-describedby={reasonNeeded ? 'reason-confirm-needed' : undefined}
            >
              {saving ? (
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
              ) : (
                <ShieldCheck className="h-4 w-4" aria-hidden />
              )}
              {submitLabel}
            </Button>
          </DialogFooter>
        </DialogForm>
      </DialogContent>
    </Dialog>
  )
}
