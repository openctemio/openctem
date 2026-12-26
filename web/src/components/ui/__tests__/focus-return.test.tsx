import * as React from 'react'
import { afterEach, describe, expect, it } from 'vitest'
import { cleanup, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { AlertDialog, AlertDialogContent, AlertDialogTitle } from '@/components/ui/alert-dialog'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Sheet, SheetContent, SheetDescription, SheetTitle } from '@/components/ui/sheet'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { resetOpenerForTests } from '@/components/ui/focus-return'

/**
 * After Escape, keyboard focus is back on the button the person pressed to
 * start. Opening a surface from a menu item is the case that lost it: the
 * menu has gone when the surface closes.
 */
afterEach(() => {
  cleanup()
  resetOpenerForTests()
})

type Kind = 'dialog' | 'alert' | 'sheet'

function Surface({
  kind,
  open,
  onOpenChange,
}: {
  kind: Kind
  open: boolean
  onOpenChange: (o: boolean) => void
}) {
  if (kind === 'dialog')
    return (
      <Dialog open={open} onOpenChange={onOpenChange}>
        <DialogContent>
          <DialogTitle>Surface</DialogTitle>
          <DialogDescription>text</DialogDescription>
          <button>inside</button>
        </DialogContent>
      </Dialog>
    )
  if (kind === 'alert')
    return (
      <AlertDialog open={open} onOpenChange={onOpenChange}>
        <AlertDialogContent>
          <AlertDialogTitle>Surface</AlertDialogTitle>
          <button>inside</button>
        </AlertDialogContent>
      </AlertDialog>
    )
  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent>
        <SheetTitle>Surface</SheetTitle>
        <SheetDescription>text</SheetDescription>
        <button>inside</button>
      </SheetContent>
    </Sheet>
  )
}

function FromMenu({ kind }: { kind: Kind }) {
  const [open, setOpen] = React.useState(false)
  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger>Actions</DropdownMenuTrigger>
        <DropdownMenuContent>
          <DropdownMenuItem onSelect={() => setOpen(true)}>Open it</DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      <Surface kind={kind} open={open} onOpenChange={setOpen} />
    </>
  )
}

describe.each<Kind>(['dialog', 'alert', 'sheet'])(
  'focus after Escape: %s opened from a menu item',
  (kind) => {
    it('returns to the button that opened the menu', async () => {
      const user = userEvent.setup()
      render(<FromMenu kind={kind} />)
      const trigger = screen.getByRole('button', { name: 'Actions' })
      await user.click(trigger)
      await user.click(await screen.findByRole('menuitem', { name: 'Open it' }))
      await screen.findByText('Surface')
      await user.keyboard('{Escape}')
      await waitFor(() => expect(screen.queryByText('Surface')).toBeNull())
      await waitFor(() => expect(document.activeElement).toBe(trigger))
    })
  }
)

describe('focus after Escape: the caller keeps control', () => {
  it('a Dialog whose onCloseAutoFocus prevents the default is left alone', async () => {
    const user = userEvent.setup()
    function T() {
      const [open, setOpen] = React.useState(false)
      return (
        <>
          <DropdownMenu>
            <DropdownMenuTrigger>Actions</DropdownMenuTrigger>
            <DropdownMenuContent>
              <DropdownMenuItem onSelect={() => setOpen(true)}>Open it</DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
          <Dialog open={open} onOpenChange={setOpen}>
            <DialogContent onCloseAutoFocus={(e) => e.preventDefault()}>
              <DialogTitle>Surface</DialogTitle>
              <DialogDescription>text</DialogDescription>
            </DialogContent>
          </Dialog>
        </>
      )
    }
    render(<T />)
    await user.click(screen.getByRole('button', { name: 'Actions' }))
    await user.click(await screen.findByRole('menuitem', { name: 'Open it' }))
    await screen.findByText('Surface')
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByText('Surface')).toBeNull())
    await new Promise((r) => setTimeout(r, 30))
    expect(document.activeElement).toBe(document.body)
  })

  it('a Popover and a menu give focus back to their own button', async () => {
    const user = userEvent.setup()
    render(
      <>
        <Popover>
          <PopoverTrigger>Pop</PopoverTrigger>
          <PopoverContent>
            <button>in</button>
          </PopoverContent>
        </Popover>
        <DropdownMenu>
          <DropdownMenuTrigger>Menu</DropdownMenuTrigger>
          <DropdownMenuContent>
            <DropdownMenuItem>One</DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </>
    )
    const pop = screen.getByRole('button', { name: 'Pop' })
    await user.click(pop)
    await screen.findByRole('button', { name: 'in' })
    await user.keyboard('{Escape}')
    await waitFor(() => expect(document.activeElement).toBe(pop))
    const menu = screen.getByRole('button', { name: 'Menu' })
    await user.click(menu)
    await screen.findByRole('menuitem', { name: 'One' })
    await user.keyboard('{Escape}')
    await waitFor(() => expect(document.activeElement).toBe(menu))
  })
})
