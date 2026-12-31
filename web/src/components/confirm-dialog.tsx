'use client'

import { useEffect, useId, useRef, useState } from 'react'
import { cn } from '@/lib/utils'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { Label } from '@/components/ui/label'
import {
  AlertDialog,
  AlertDialogBody,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { Button } from '@/components/ui/button'
import { ReasonNeededHint, useReasonNeeded } from '@/components/ui/reason-needed'
import { HintText } from '@/components/ui/hint-text'
import { useTranslation } from '@/context/i18n-provider'

/**
 * What the action will change, shown before the user confirms it: a sentence
 * that carries the count (the caller words and translates it, for example
 * "12 findings become Accepted risk"), and the first few names behind it.
 */
export type ConfirmPreview = {
  summary: React.ReactNode
  /** Names of the items touched; the first CONFIRM_SAMPLE_SIZE are listed. */
  names?: readonly string[]
  /** How many items in all, when `names` holds only the first page of them. */
  total?: number
}

/** A free-text reason the action records (shown in the audit trail). */
export type ConfirmReason = {
  /** The confirm button stays disabled until the reason has text. */
  required?: boolean
  /** Fewer characters than this (after trimming) counts as empty. Default 1. */
  minLength?: number
  maxLength?: number
  label?: string
  placeholder?: string
}

type ConfirmDialogProps = {
  open: boolean
  onOpenChange: (open: boolean) => void
  title: React.ReactNode
  disabled?: boolean
  desc: React.JSX.Element | string
  cancelBtnText?: string
  confirmText?: React.ReactNode
  destructive?: boolean
  /**
   * Runs the action. When it returns a promise, both buttons stay disabled
   * until it settles, so a second click cannot fire the action twice.
   */
  handleConfirm: (reason?: string) => unknown
  isLoading?: boolean
  className?: string
  children?: React.ReactNode
  /**
   * For actions that cannot be undone: the confirm button stays disabled until
   * the user types this exact text (e.g. the organization's name). Matching is
   * case-sensitive; surrounding spaces and Unicode composition (an input method
   * may type "ế" as e + two combining marks) are ignored. Pasting is allowed.
   */
  typeToConfirm?: string
  /** What will change, with a count: see ConfirmPreview. */
  preview?: ConfirmPreview
  /**
   * Asks for a reason. It is passed to handleConfirm, trimmed. With
   * `required`, the confirm button stays disabled until it has text.
   */
  reason?: ConfirmReason
  /**
   * What happens besides the description, as short items (8 words each; at
   * most CONFIRM_MAX_CONSEQUENCES): "Sessions end", "API keys suspended".
   * A destructive dialog lists its consequences here, not in a paragraph.
   */
  consequences?: readonly React.ReactNode[]
  /**
   * The action is recorded in the audit log: shows the Audited mark instead
   * of a sentence saying so. A string replaces the mark's tooltip with what
   * else happens (for example who is e-mailed), so no fact is lost.
   */
  audited?: boolean | string
}

/** UI rules v2 (R2): a destructive dialog lists up to three consequences. */
export const CONFIRM_MAX_CONSEQUENCES = 3

/** True when `reason` satisfies what the dialog asks for. */
export function reasonIsValid(text: string, reason?: ConfirmReason): boolean {
  if (!reason?.required) return true
  return text.trim().length >= (reason.minLength ?? 1)
}

/** True when what the user typed confirms `expected` (see typeToConfirm). */
export function typedTextMatches(typed: string, expected: string): boolean {
  return typed.trim().normalize('NFC') === expected.trim().normalize('NFC')
}

/** Bulk deletes of this many items or more ask the user to type the count. */
export const BULK_TYPE_TO_CONFIRM_MIN = 10

/** The typeToConfirm value for a bulk action: the count once it is large. */
export function bulkTypeToConfirm(count: number): string | undefined {
  return count >= BULK_TYPE_TO_CONFIRM_MIN ? String(count) : undefined
}

/**
 * The typeToConfirm value for an action that cannot be undone on a selection:
 * the item's name when one is selected, otherwise the count. Each item alone
 * would ask for its name, so a selection always asks for something.
 */
export function irreversibleTypeToConfirm(names: readonly string[]): string {
  return names.length === 1 && names[0] ? names[0] : String(names.length)
}

/** How many names ConfirmSample lists before "and N more". */
export const CONFIRM_SAMPLE_SIZE = 5

/**
 * The first few names of the items an action touches, so the user sees what a
 * count stands for before confirming it.
 */
export function ConfirmSample({ names, total }: { names: readonly string[]; total?: number }) {
  const { t } = useTranslation()
  const all = total ?? names.length
  const shown = names.slice(0, CONFIRM_SAMPLE_SIZE)
  if (shown.length === 0) return null
  const more = all - shown.length
  return (
    <div className="rounded-md border bg-muted/40 p-3 text-sm">
      <ul className="space-y-1">
        {shown.map((name, i) => (
          <li key={`${i}-${name}`} className="truncate font-medium" title={name}>
            {name}
          </li>
        ))}
      </ul>
      {more > 0 && (
        <p className="mt-2 text-muted-foreground">
          {t('confirm.sampleMore', 'and {count} more', { count: more })}
        </p>
      )}
    </div>
  )
}

export function ConfirmDialog(props: ConfirmDialogProps) {
  const {
    title,
    desc,
    children,
    className,
    confirmText,
    cancelBtnText,
    destructive,
    isLoading,
    disabled = false,
    handleConfirm,
    typeToConfirm,
    preview,
    reason,
    consequences,
    audited,
    ...actions
  } = props
  const { t } = useTranslation()
  const inputId = useId()
  const reasonId = useId()
  const reasonHintId = useId()
  const [typed, setTyped] = useState('')
  const [reasonText, setReasonText] = useState('')
  const inputRef = useRef<HTMLInputElement>(null)
  const [running, setRunning] = useState(false)
  // Closed by the caller after the action (not by Cancel): forget what was
  // typed, so the next open of this dialog starts empty.
  useEffect(() => {
    if (!actions.open) {
      setTyped('')
      setReasonText('')
    }
  }, [actions.open])
  const typedOk = !typeToConfirm || typedTextMatches(typed, typeToConfirm)
  const reasonOk = reasonIsValid(reasonText, reason)
  // A required reason that is still missing is said, not only enforced.
  const neededText = useReasonNeeded(reasonText, reason?.minLength)
  const reasonNeeded = reason?.required && !reasonOk ? neededText : undefined
  const busy = !!isLoading || running
  const auditTip =
    typeof audited === 'string'
      ? audited
      : t('confirm.audited.tip', 'Recorded in the audit log with your name and the time.')
  if (
    process.env.NODE_ENV !== 'production' &&
    consequences &&
    consequences.length > CONFIRM_MAX_CONSEQUENCES
  ) {
    console.warn(
      `ConfirmDialog: ${consequences.length} consequences; list at most ${CONFIRM_MAX_CONSEQUENCES} and move the rest to the docs.`
    )
  }
  const [typeBefore, typeAfter = ''] = t('confirm.typeToConfirm', 'Type {text} to confirm').split(
    '{text}'
  )
  const onConfirm = () => {
    if (busy || disabled || !typedOk || !reasonOk) return
    const result = reason ? handleConfirm(reasonText.trim()) : handleConfirm()
    if (result && typeof (result as PromiseLike<unknown>).then === 'function') {
      setRunning(true)
      const done = () => setRunning(false)
      ;(result as PromiseLike<unknown>).then(done, done)
    }
  }
  return (
    <AlertDialog
      {...actions}
      onOpenChange={(open) => {
        // Esc and outside clicks do not close it while the action runs.
        if (!open && busy) return
        if (!open) {
          setTyped('')
          setReasonText('')
        }
        actions.onOpenChange(open)
      }}
    >
      <AlertDialogContent
        className={cn(className)}
        typingSurface={typeToConfirm ? 'type-to-confirm' : undefined}
        onOpenAutoFocus={(e) => {
          // With typed confirmation the field gets focus (Enter in it does
          // nothing); otherwise Cancel keeps it, so Enter on open cancels.
          if (typeToConfirm && inputRef.current) {
            e.preventDefault()
            inputRef.current.focus()
          }
        }}
      >
        <AlertDialogHeader className="text-start">
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription asChild>
            {/* Full width: a list that measures its own room gets none in a header that shrinks to its text. */}
            <div className="w-full">
              {desc}
              {consequences && consequences.length > 0 && (
                <ul data-testid="confirm-consequences" className="mt-2 list-disc space-y-0.5 ps-5">
                  {consequences.map((c, i) => (
                    <li key={i}>{c}</li>
                  ))}
                </ul>
              )}
            </div>
          </AlertDialogDescription>
          {audited && (
            <p data-testid="confirm-audited" className="text-cap text-muted-foreground">
              <HintText hint={auditTip} srHint={auditTip}>
                {t('confirm.audited.label', 'Audited')}
              </HintText>
            </p>
          )}
        </AlertDialogHeader>
        {children || typeToConfirm || preview || reason ? (
          <AlertDialogBody className="space-y-4">
            {preview && (
              <div className="space-y-2" data-testid="confirm-preview">
                <p className="text-sm font-medium">{preview.summary}</p>
                {preview.names && preview.names.length > 0 && (
                  <ConfirmSample names={preview.names} total={preview.total} />
                )}
              </div>
            )}
            {children}
            {reason && (
              <div className="space-y-2">
                <Label htmlFor={reasonId} className="block font-normal">
                  {reason.label ?? t('confirm.reasonLabel', 'Reason')}
                  {!reason.required && (
                    <span className="text-muted-foreground">
                      {' '}
                      {t('confirm.reasonOptional', '(optional)')}
                    </span>
                  )}
                </Label>
                <Textarea
                  id={reasonId}
                  value={reasonText}
                  onChange={(e) => setReasonText(e.target.value)}
                  placeholder={reason.placeholder}
                  maxLength={reason.maxLength}
                  aria-required={reason.required || undefined}
                  aria-describedby={reasonNeeded ? reasonHintId : undefined}
                  rows={3}
                />
                <ReasonNeededHint id={reasonHintId} reason={reasonNeeded} />
              </div>
            )}
            {typeToConfirm && (
              <div className="space-y-2">
                <Label htmlFor={inputId} className="block font-normal leading-snug">
                  {typeBefore}
                  <span className="font-semibold break-words">{typeToConfirm}</span>
                  {typeAfter}
                </Label>
                <Input
                  ref={inputRef}
                  id={inputId}
                  value={typed}
                  onChange={(e) => setTyped(e.target.value)}
                  onKeyDown={(e) => {
                    // Enter in the typed field never fires the action.
                    if (e.key === 'Enter') e.preventDefault()
                  }}
                  autoComplete="off"
                  // Phone keyboards capitalise the first letter, which breaks
                  // the exact match.
                  autoCapitalize="none"
                  spellCheck={false}
                />
              </div>
            )}
          </AlertDialogBody>
        ) : null}
        <AlertDialogFooter>
          <AlertDialogCancel disabled={busy}>
            {cancelBtnText ?? t('confirm.cancel', 'Cancel')}
          </AlertDialogCancel>
          <Button
            variant={destructive ? 'destructive' : 'default'}
            onClick={onConfirm}
            disabled={disabled || busy || !typedOk || !reasonOk}
            aria-describedby={reasonNeeded ? reasonHintId : undefined}
          >
            {confirmText ?? t('confirm.continue', 'Continue')}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
