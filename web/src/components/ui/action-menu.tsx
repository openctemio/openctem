'use client'

/**
 * The one "⋯" actions menu (web/docs/ui-style-contract.md, "Floating
 * surfaces"): one item model, two renderers. From 768 px up it is the kit's
 * anchored menu. Below it, the menu decides by fit (`action-menu-fit.ts`): a
 * short menu that fits beside its trigger stays anchored with 44 px rows; a
 * long one, one with a submenu, or one that would not fit opens as a bottom
 * sheet titled with the object's name (`action-sheet.tsx`, loaded only when a
 * phone needs it). Call sites never choose.
 *
 * Both renderers take the same items, so an item is never enabled on one and
 * disabled on the other. A click inside the menu or the sheet stays in it:
 * it never reaches a clickable row or card the trigger sits in. Permission
 * gating stays with the caller: pass only the items the user may see (hidden
 * without permission), and give an item that does not apply a
 * `disabledReason`. A destructive item opens a confirmation from its
 * `onSelect`; it never acts directly.
 *
 * A menu of one item is not a menu (owner rule: an overflow menu never holds
 * a single item): with exactly one action left (after permission and width
 * folding) the menu draws that action as a button instead. With an icon the
 * trigger itself becomes the action, in the trigger's place and size, named
 * and titled by it; without one it is a small outline button with the
 * action's label. Pages need not special-case a lone item, and the page shows
 * no dev warning for it. A lone destructive action (Delete, Remove, Revoke)
 * is the exception: it stays behind the "..." trigger, so a row never shows a
 * bare destructive button; a row's other direct action joins that menu
 * instead.
 *
 * Only this file is in the routes' first-load code: the menu itself
 * (`action-menu-impl.tsx`) loads right after the page shows. A press on the
 * trigger before it is in is kept, and opens the menu when it arrives.
 */
import * as React from 'react'
import { useRouter } from 'next/navigation'

import type { ActionMenuAction, ActionMenuEntry } from '@/components/ui/action-menu-model'
import { Button } from '@/components/ui/button'
import { heldByUnsavedChanges } from '@/hooks/use-unsaved-changes-guard'
import { safeHref } from '@/lib/safe-href'
import { loadPart } from '@/lib/deployment-skew'

export type {
  ActionMenuAction,
  ActionMenuEntry,
  ActionMenuGroup,
  ActionMenuSubmenu,
  NormalizedActionMenu,
} from '@/components/ui/action-menu-model'

export type ActionMenuProps = {
  /** The menu's items, in order of use (most frequent first). */
  items: ActionMenuEntry[]
  /** The button that opens the menu (an icon button with an accessible name). */
  trigger: React.ReactElement
  /** Name of the object the actions apply to: the sheet title on a phone. */
  title: string
  /** What the sheet is for, read with its title on a phone, e.g. "Actions for {name}". */
  label: string
  /**
   * Keep the "..." trigger and its menu even when one action is left. For a
   * toolbar whose controls must hold still while its items come and go (saved
   * view, filter): a lone action drawn as a button would change the control's
   * width and name each time the item count changes.
   */
  keepMenu?: boolean
  /**
   * Controlled open state, for a page that opens the menu itself (a Create
   * menu, a shortcut, `?new=asset`). It opens whatever the menu is here: the
   * anchored menu, or the bottom sheet on a phone. Leave both out for the
   * usual menu that opens from its trigger.
   */
  open?: boolean
  onOpenChange?: (open: boolean) => void
}

/** A press on the trigger that came before the menu's code: by pointer or by Enter/Space. */
export type PendingOpen = 'pointer' | 'keyboard'

type ImplModule = typeof import('./action-menu-impl')

let loaded: ImplModule | undefined

/** Loads the menu's code (also the way to have it in before the first render). */
export function preloadActionMenu(): Promise<ImplModule> {
  return import('./action-menu-impl').then((m) => (loaded = m))
}

// Once the code is in, a menu that mounts later renders at once: React reads a
// thenable that calls back synchronously without suspending. So only the first
// menu on a page shows its trigger busy, and the button is never swapped
// under a press that is still in flight.
const ActionMenuImpl = React.lazy(
  () =>
    (loaded
      ? { then: (resolve: (m: ImplModule) => void) => resolve(loaded as ImplModule) }
      : loadPart(preloadActionMenu)) as Promise<ImplModule>
)

/** False when no item would show (an empty list, or only empty submenus). */
function hasItems(items: ActionMenuEntry[]): boolean {
  return items.some((e) => e.kind !== 'sub' || e.items.length > 0)
}

/**
 * The one action of a menu that would hold a single item, else null. A lone
 * destructive action is never one: it stays behind the "..." trigger, the one
 * menu that may hold a single item, so a row never shows a bare Delete.
 */
export function soleAction(items: ActionMenuEntry[]): ActionMenuAction | null {
  const shown = items.flatMap((e) => (e.kind === 'sub' ? e.items : [e]))
  return shown.length === 1 && !shown[0].destructive ? shown[0] : null
}

/**
 * The one action as a button: the trigger itself when the action has an icon
 * (same place, size and look), else a small outline button with its label
 * (a label does not fit an icon button).
 */
function SoleActionButton({
  item,
  trigger,
}: {
  item: ActionMenuAction
  trigger: React.ReactElement
}) {
  const router = useRouter()
  const Icon = item.icon
  const onClick = (e: React.MouseEvent) => {
    e.stopPropagation()
    if (item.disabledReason) return
    if (item.href) {
      const href = safeHref(item.href) ?? '/'
      if (!heldByUnsavedChanges(href)) router.push(href)
    } else item.onSelect?.()
  }
  if (!Icon)
    return (
      <Button
        type="button"
        variant="outline"
        size="sm"
        data-sole-action=""
        // A disabled action says why, as its menu item would.
        aria-label={item.disabledReason ? `${item.label}: ${item.disabledReason}` : undefined}
        title={item.disabledReason}
        disabled={!!item.disabledReason}
        onClick={onClick}
      >
        {item.label}
      </Button>
    )
  return React.cloneElement(trigger as React.ReactElement<Record<string, unknown>>, {
    'aria-label': item.label,
    title: item.disabledReason ?? item.label,
    'aria-haspopup': undefined,
    'data-sole-action': '',
    disabled: !!item.disabledReason,
    children: <Icon aria-hidden="true" />,
    onClick,
  })
}

/**
 * The trigger as it shows while the menu's code loads: marked busy, and a
 * press on it is kept (`onPress`) instead of lost.
 */
export function pendingTrigger(
  trigger: React.ReactElement,
  onPress: (how: PendingOpen) => void
): React.ReactElement {
  return React.cloneElement(trigger as React.ReactElement<Record<string, unknown>>, {
    'aria-busy': true,
    'data-action-menu-pending': '',
    onClick: (e: React.MouseEvent) => {
      e.stopPropagation()
      // A click with no pointer position came from Enter or Space.
      onPress(e.detail === 0 ? 'keyboard' : 'pointer')
    },
  })
}

export function ActionMenu(props: ActionMenuProps) {
  const [pending, setPending] = React.useState<PendingOpen | undefined>(undefined)
  const sole = props.keepMenu ? null : soleAction(props.items)
  if (!hasItems(props.items)) return null
  if (sole) return <SoleActionButton item={sole} trigger={props.trigger} />
  return (
    <React.Suspense fallback={pendingTrigger(props.trigger, setPending)}>
      <ActionMenuImpl {...props} pendingOpen={pending} />
    </React.Suspense>
  )
}
