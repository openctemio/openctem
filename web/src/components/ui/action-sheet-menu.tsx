'use client'

/**
 * A phone menu whose code comes with the page. `ActionMenu` loads its sheet on
 * demand; a menu that must also open while the server cannot be reached (the
 * console's account menu with Sign out) uses this one. Same items, same sheet.
 */
import * as React from 'react'

import { normalizeActionItems, type ActionMenuEntry } from '@/components/ui/action-menu-model'
import ActionSheet from '@/components/ui/action-sheet'

export function ActionSheetMenu({
  items,
  trigger,
  title,
  label,
}: {
  items: ActionMenuEntry[]
  /** The button that opens the sheet, with an accessible name. */
  trigger: React.ReactElement
  /** Name of the object the actions apply to: the sheet title. */
  title: string
  /** What the sheet is for, read with its title. */
  label: string
}) {
  const [open, setOpen] = React.useState(false)
  const [byKeyboard, setByKeyboard] = React.useState(false)
  const triggerRef = React.useRef<HTMLElement | null>(null)
  const menu = React.useMemo(() => normalizeActionItems(items), [items])
  return (
    <>
      {React.cloneElement(trigger as React.ReactElement<Record<string, unknown>>, {
        ref: triggerRef,
        'aria-haspopup': 'dialog',
        'aria-expanded': open,
        onClick: (e: React.MouseEvent) => {
          // A click with no pointer position came from Enter or Space.
          setByKeyboard(e.detail === 0)
          setOpen(true)
        },
      })}
      <ActionSheet
        open={open}
        onOpenChange={setOpen}
        menu={menu}
        title={title}
        label={label}
        focusFirstRow={byKeyboard}
        returnFocusTo={triggerRef}
      />
    </>
  )
}
