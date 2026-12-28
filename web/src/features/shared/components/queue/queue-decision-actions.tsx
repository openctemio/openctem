'use client'

import { useId } from 'react'
import { Check, Loader2, Lock, MoreHorizontal, X } from 'lucide-react'
import { toast } from 'sonner'
import { ActionMenu, type ActionMenuEntry } from '@/components/ui/action-menu'
import { Button } from '@/components/ui/button'
import { DisabledReason } from '@/components/ui/disabled-reason'
import { HintText } from '@/components/ui/hint-text'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'

/**
 * The decision controls of one queue item: at most two direct decisions
 * (Approve, Reject) and one More menu for everything else.
 *
 * - `canDecide` false (the user lacks the permission): no decision controls.
 * - `own` (the four-eyes rule: nobody decides a request they made): the
 *   decision controls are absent and "Your request" stands in their place,
 *   with an info icon and the reason in its tooltip (hover, focus or a tap) in a table row and written out on a
 *   card (`layout="card"`).
 * - `disabledReason`: the two decisions stay visible but off, and say why on
 *   hover and focus; the other items of More stay.
 * - `approveBlocked`: the user may reject but not approve this item; Approve
 *   is disabled and the reason stands beside it as for `own`.
 * - `menu`: only the items the user may use; with none, no More.
 * - `busy`: the row's own request is in flight; every control is inert and
 *   More spins.
 * - `stepUpHint`: the first decision asks the user to confirm their sign-in
 *   before it is saved; it carries a lock and the sentence (on hover and
 *   focus, and as its description for assistive technology).
 *
 * In a table row the two decisions are text buttons (the column stays
 * narrow); on a card they carry their icon. A list's phone card
 * (`layout="compact"`, `QueueCard`) has one main action: the first decision
 * with its icon, then More, whose first item is the second decision; "Your
 * request" reads as in a row, so the controls fit the end of the card's facts
 * line.
 *
 * The buttons are named by their visible label and the item ("Approve {name}",
 * "Merge {name}"), so a list of
 * identical "Approve" buttons can be told apart by assistive technology.
 */
export function QueueDecisionActions({
  name,
  itemId,
  canDecide,
  own = false,
  ownLabel,
  ownReason,
  busy = false,
  disabledReason,
  onApprove,
  onReject,
  approveLabel,
  rejectLabel,
  approveAccessibleName,
  rejectAccessibleName,
  stepUpHint,
  approveBlocked,
  menu,
  layout = 'row',
  className,
}: {
  /** The item's name, for the accessible names of its controls. */
  name: string
  /**
   * The item's id, so a dialog opened from these controls finds them again
   * when it closes (the list may have drawn the row anew meanwhile).
   */
  itemId?: string
  canDecide: boolean
  own?: boolean
  ownLabel?: string
  ownReason?: string
  busy?: boolean
  disabledReason?: string
  onApprove: () => void
  onReject: () => void
  /** The first decision's visible label (default "Approve"). */
  approveLabel?: string
  /** The second decision's visible label (default "Reject"). */
  rejectLabel?: string
  /**
   * The first decision's accessible name when "{label} {name}" does not read
   * well (e.g. "Merge {name}" is fine, "Keep {name} separate" is not).
   */
  approveAccessibleName?: string
  /** The second decision's accessible name, as `approveAccessibleName`. */
  rejectAccessibleName?: string
  /** Said on the first decision when it asks for a sign-in confirmation. */
  stepUpHint?: string
  /** Why the first decision is not open to this user, who may still refuse. */
  approveBlocked?: string
  menu?: ActionMenuEntry[]
  layout?: 'row' | 'card' | 'compact'
  className?: string
}) {
  const { t } = useTranslation()
  const approve = approveLabel ?? t('queue.decision.approve', 'Approve')
  const reject = rejectLabel ?? t('queue.decision.reject', 'Reject')
  // A button is announced by what it says plus the item ("Merge {name}"),
  // never by a fixed word that differs from its visible label.
  const approveName =
    approveAccessibleName ??
    t('queue.decision.actionNamed', '{action} {name}', { action: approve, name })
  const rejectName =
    rejectAccessibleName ??
    t('queue.decision.actionNamed', '{action} {name}', { action: reject, name })
  const yours = ownLabel ?? t('queue.decision.own', 'Your request')
  const why = ownReason ?? t('queue.decision.ownReason', 'Someone else decides a request you made.')
  const menuLabel = t('common.actionMenu.label', 'Actions for {name}', { name })
  const compact = layout === 'compact'
  // On a list's phone card the second decision is the first item of More.
  const items: ActionMenuEntry[] =
    compact && canDecide && !own
      ? [
          // A refusal: red in the menu, and never drawn as a bare icon
          // button when it is the menu's only item.
          {
            id: 'queue-reject',
            label: reject,
            icon: X,
            onSelect: onReject,
            disabledReason,
            group: 'decision',
            destructive: true,
          },
          ...(menu ?? []),
        ]
      : (menu ?? [])
  const hintBase = useId()
  if (!canDecide && items.length === 0) return null
  const hintId = `${hintBase}-stepup`
  const blockedId = `${hintBase}-blocked`
  const approveButton = (
    <Button
      size="sm"
      variant="outline"
      disabled={busy || !!disabledReason}
      // Blocked, not disabled: it stays in the tab order, and a press (a phone
      // has no hover) says why.
      aria-disabled={approveBlocked ? true : undefined}
      onClick={approveBlocked ? () => toast.info(approveBlocked) : onApprove}
      data-slot="queue-approve"
      aria-label={approveName}
      aria-describedby={approveBlocked ? blockedId : stepUpHint ? hintId : undefined}
      className={approveBlocked ? 'cursor-not-allowed opacity-50' : undefined}
    >
      {layout !== 'row' && <Check className="me-1 h-4 w-4" aria-hidden />}
      {approve}
      {stepUpHint && <Lock className="ms-1 size-3.5" aria-hidden />}
    </Button>
  )

  return (
    <div
      data-slot="queue-decision-actions"
      data-queue-item={itemId}
      className={cn(
        'flex items-center gap-2',
        layout === 'card' ? 'justify-start' : 'justify-end',
        className
      )}
    >
      {canDecide &&
        (own ? (
          layout === 'card' ? (
            <p
              data-slot="queue-own-request"
              className="min-w-0 flex-1 text-xs text-muted-foreground"
            >
              <span className="font-medium text-foreground">{yours}</span> {why}
            </p>
          ) : (
            // It stands in for the decision buttons: their height, so the row
            // of controls keeps one height (28, 36 below 768).
            <HintText
              data-slot="queue-own-request"
              hint={why}
              srHint={why}
              className="h-control-dense text-cap whitespace-nowrap text-muted-foreground max-md:h-control-touch-dense"
            >
              {yours}
            </HintText>
          )
        ) : (
          <>
            {disabledReason ? (
              <DisabledReason reason={disabledReason}>{approveButton}</DisabledReason>
            ) : approveBlocked ? (
              <>
                <Tooltip>
                  <TooltipTrigger asChild>{approveButton}</TooltipTrigger>
                  <TooltipContent className="max-w-xs text-xs">{approveBlocked}</TooltipContent>
                </Tooltip>
                <span id={blockedId} className="sr-only">
                  {approveBlocked}
                </span>
              </>
            ) : stepUpHint ? (
              <>
                <Tooltip>
                  <TooltipTrigger asChild>{approveButton}</TooltipTrigger>
                  <TooltipContent className="max-w-xs text-xs">{stepUpHint}</TooltipContent>
                </Tooltip>
                <span id={hintId} className="sr-only">
                  {stepUpHint}
                </span>
              </>
            ) : (
              approveButton
            )}
            {!compact && (
              <DisabledReason reason={disabledReason}>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy || !!disabledReason}
                  onClick={onReject}
                  data-slot="queue-reject"
                  aria-label={rejectName}
                >
                  {layout === 'card' && <X className="me-1 h-4 w-4" aria-hidden />}
                  {reject}
                </Button>
              </DisabledReason>
            )}
          </>
        ))}
      {items.length > 0 && (
        <ActionMenu
          title={name}
          label={menuLabel}
          items={items}
          trigger={
            <Button
              size="icon-sm"
              variant="ghost"
              disabled={busy}
              aria-label={menuLabel}
              className={layout === 'card' ? 'ms-auto' : undefined}
            >
              {busy ? (
                <Loader2 className="animate-spin" aria-hidden />
              ) : (
                <MoreHorizontal aria-hidden />
              )}
            </Button>
          }
        />
      )}
    </div>
  )
}
