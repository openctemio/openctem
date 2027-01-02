'use client'

import { useEffect, useId, useState, type FormEvent, type ReactNode } from 'react'
import { Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogForm,
  DialogBody,
} from '@/components/ui/dialog'
import { DialogSubmitError } from '@/components/ui/dialog-submit-error'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { typedTextMatches } from '@/components/confirm-dialog'
import { Textarea } from '@/components/ui/textarea'
import { useTranslation } from '@/context/i18n-provider'
import { AdminApiError } from '@console/lib/admin-api/client'
import { isSecondApprovalNeeded } from '@console/lib/admin-api/second-approval'
import { isCodeRefusal, StepUpCodeField, useReasonAndCode } from './step-up-code-hint'
import { UnlockFields, useUnlockAndConfirm, type UnlockFor } from './unlock-and-confirm'

/** Shortest reason the console accepts for a sensitive action. */
export const REASON_MIN = 10
export const REASON_MAX = 500

type Translate = (key: string, fallback: string, vars?: Record<string, string | number>) => string

/**
 * What a refused step-up action tells the administrator: a missing code and a
 * role that may not act get their own words; any other refusal (a rejected or
 * reused code, a missing reason) shows the API's message.
 */
export function stepUpErrorMessage(err: unknown, t: Translate): string {
  if (!(err instanceof AdminApiError))
    return t('admin.confirm.failed', 'The action failed. Try again.')
  if (err.code === 'STEP_UP_REQUIRED')
    return t('admin.confirm.codeRequired', 'Enter a fresh code from your authenticator.')
  if (err.code === 'WEBAUTHN_REQUIRED')
    return t('admin.confirm.keyRequired', 'Confirm this action with your security key or passkey.')
  if (err.status === 403)
    return t('admin.confirm.roleRefused', 'Your console role cannot do this. Ask a platform owner.')
  return err.message
}

export interface AdminConfirmProof {
  /** Why the administrator acts; kept in the admin audit row. */
  reason: string
  /** A fresh console authenticator code (step-up), when asked for. */
  totp_code?: string
  /** Set after an unlock: send it with the action. */
  confirmNonce?: string
}

export interface AdminConfirmDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  title: string
  description: ReactNode
  confirmLabel: string
  /**
   * An example reason for this very action (translated), e.g. "Left the
   * company, ticket 2231" for deactivating an administrator. Every action has
   * its own: one generic example fits none of them.
   */
  reasonPlaceholder: string
  /** Red confirm button for an action that takes something away. */
  destructive?: boolean
  /** Ask for a fresh authenticator code too (the API demands step-up). */
  requireCode?: boolean
  /**
   * The route accepts a request without a code inside the step-up window (see
   * useReasonAndCode). Never set it for a route that asks every time.
   */
  rideWindow?: boolean
  /** Start the reason from the unlock reason; ignored when the organization sees it. */
  fillReason?: boolean
  /** Extra fields above the reason (e.g. the new owner's email). */
  children?: ReactNode
  /** False while the extra fields are not complete. */
  canSubmit?: boolean
  /**
   * For an action that cannot be undone: the confirm button stays disabled
   * until this exact text (e.g. the organization's name) is typed. Matching
   * ignores surrounding spaces and Unicode composition, as in ConfirmDialog.
   */
  typeToConfirm?: string
  /** A reason that was already typed for the same act; it can still be changed. */
  initialReason?: string
  /** The reason goes to the organization's own audit log too: say so. */
  organizationSees?: boolean
  /**
   * The action may start from a read-only session: the dialog then asks for one
   * code that unlocks editing and confirms this action.
   */
  unlockFor?: UnlockFor
  onConfirm: (proof: AdminConfirmProof) => Promise<void>
}

/**
 * The console's one confirmation for a sensitive action: what will happen, a
 * required reason (it goes to the admin audit log), and, when the API demands
 * step-up, a fresh authenticator code. The API's refusal is shown as is; the
 * dialog stays open so the administrator can correct and retry.
 */
export function AdminConfirmDialog({
  open,
  onOpenChange,
  title,
  description,
  confirmLabel,
  reasonPlaceholder,
  destructive,
  requireCode,
  rideWindow = false,
  fillReason = false,
  children,
  canSubmit = true,
  typeToConfirm,
  initialReason,
  organizationSees = false,
  unlockFor,
  onConfirm,
}: AdminConfirmDialogProps) {
  const { t } = useTranslation()
  const reasonId = useId()
  const codeId = useId()
  const typedId = useId()
  const [typed, setTyped] = useState('')
  // The reason and the one-time code: cleared every time the dialog opens or closes.
  const rc = useReasonAndCode(open, {
    rideWindow: !!requireCode && rideWindow,
    fillReason: fillReason && !organizationSees,
  })
  const { reason, setReason, code, setCode, codeOptional } = rc
  const unlock = useUnlockAndConfirm(open, unlockFor)
  // A reason an organization reads is always typed, never filled.
  const filled = unlock.needed && !organizationSees ? unlockFor?.reason : undefined
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const reasonOk = reason.trim().length >= REASON_MIN && reason.trim().length <= REASON_MAX
  const codeOk = unlock.needed ? unlock.codeOk : !requireCode || rc.codeOk
  const typedOk = !typeToConfirm || typedTextMatches(typed, typeToConfirm)
  const [typeBefore, typeAfter = ''] = t('confirm.typeToConfirm', 'Type {text} to confirm').split(
    '{text}'
  )

  const reset = () => {
    rc.reset()
    setTyped('')
    setError(null)
    setBusy(false)
  }

  useEffect(() => {
    setTyped('')
    setError(null)
    setBusy(false)
    const start = initialReason || filled
    if (open && start) setReason(start.slice(0, REASON_MAX))
  }, [open, initialReason, filled, setReason])

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (!reasonOk || !codeOk || !typedOk || !canSubmit) return
    setBusy(true)
    setError(null)
    try {
      // A refused code is shown under its field; nothing else happens.
      const confirmed = await unlock.run(title, reason.trim())
      if (!confirmed) {
        setBusy(false)
        return
      }
      await onConfirm({
        reason: reason.trim(),
        ...(requireCode ? { totp_code: rc.submitCode } : {}),
        ...confirmed,
      })
      reset()
      onOpenChange(false)
    } catch (err) {
      if (isSecondApprovalNeeded(err)) {
        // The approval dialog takes over: nothing went wrong here.
        reset()
        onOpenChange(false)
        return
      }
      setError(stepUpErrorMessage(err, t))
      if (isCodeRefusal(err)) rc.revealCode()
      // A used code cannot be replayed: clear it so the next one is typed.
      setCode('')
      setBusy(false)
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) reset()
        onOpenChange(next)
      }}
    >
      <DialogContent>
        <DialogForm onSubmit={submit}>
          <DialogHeader>
            <DialogTitle>{title}</DialogTitle>
            <DialogDescription asChild>
              <div className="space-y-2 text-sm text-muted-foreground">{description}</div>
            </DialogDescription>
          </DialogHeader>
          <DialogBody className="space-y-4">
            {children}
            <div className="space-y-1.5">
              <Label
                htmlFor={reasonId}
                className="after:ms-0.5 after:text-destructive after:content-['*']"
              >
                {t('admin.confirm.reason', 'Reason')}
              </Label>
              <Textarea
                id={reasonId}
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                maxLength={REASON_MAX}
                rows={3}
                placeholder={reasonPlaceholder}
                aria-describedby={`${reasonId}-hint`}
                required
              />
              <p id={`${reasonId}-hint`} className="text-xs text-muted-foreground">
                {t(
                  'admin.confirm.reasonHint',
                  'At least {min} characters. Kept in the administrator audit log.',
                  { min: REASON_MIN }
                )}
                {organizationSees && (
                  <>
                    {' '}
                    {t('admin.reason.organizationSees', 'The organization will see this reason.')}
                  </>
                )}
              </p>
            </div>
            {typeToConfirm && (
              <div className="space-y-1.5">
                <Label htmlFor={typedId} className="block font-normal">
                  {typeBefore}
                  <span className="font-semibold break-words">{typeToConfirm}</span>
                  {typeAfter}
                </Label>
                <Input
                  id={typedId}
                  value={typed}
                  onChange={(e) => setTyped(e.target.value)}
                  onKeyDown={(e) => {
                    // Enter in the typed field never submits the action.
                    if (e.key === 'Enter') e.preventDefault()
                  }}
                  autoComplete="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  data-testid="admin-confirm-typed"
                />
              </div>
            )}
            <UnlockFields unlock={unlock} />
            {requireCode && !unlock.needed && !rc.codeHidden && (
              <StepUpCodeField
                id={codeId}
                value={code}
                onChange={setCode}
                optional={codeOptional}
              />
            )}
          </DialogBody>
          <DialogSubmitError message={error} />

          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              {t('common.cancel', 'Cancel')}
            </Button>
            <Button
              type="submit"
              variant={destructive ? 'destructive' : 'default'}
              disabled={busy || !reasonOk || !codeOk || !typedOk || !canSubmit}
            >
              {busy && <Loader2 className="me-2 size-4 animate-spin" />}
              {confirmLabel}
            </Button>
          </DialogFooter>
        </DialogForm>
      </DialogContent>
    </Dialog>
  )
}
