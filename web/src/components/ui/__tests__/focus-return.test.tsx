import * as React from 'react'
import { afterEach, describe, expect, it } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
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
import { closeAutoFocus, giveFocusBack, resetOpenerForTests } from '@/components/ui/focus-return'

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

describe('focus after closing: the person has already moved on', () => {
  // The focus goes back in a timer after the surface has left. On a busy page a
  // click is handled before that timer.
  const wait = () => new Promise((r) => setTimeout(r, 30))

  it('a surface opened in the meantime keeps the focus and stays open', async () => {
    render(
      <>
        {['First', 'Second'].map((name) => (
          <Popover key={name}>
            <PopoverTrigger>{name}</PopoverTrigger>
            <PopoverContent aria-label={`${name} panel`}>
              <button>{`in ${name}`}</button>
            </PopoverContent>
          </Popover>
        ))}
      </>
    )
    const second = screen.getByRole('button', { name: 'Second' })
    fireEvent.click(screen.getByRole('button', { name: 'First' }))
    await waitFor(() => expect(screen.getByRole('button', { name: 'in First' })).toHaveFocus())
    fireEvent.keyDown(document.activeElement!, { key: 'Escape' })
    expect(screen.queryByRole('dialog', { name: 'First panel' })).toBeNull()
    fireEvent.click(second)
    await wait()
    expect(screen.getByRole('dialog', { name: 'Second panel' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'in Second' })).toHaveFocus()

    fireEvent.keyDown(document.activeElement!, { key: 'Escape' })
    await waitFor(() => expect(second).toHaveFocus())
  })

  it('a field focused in the meantime keeps the focus', async () => {
    render(
      <>
        <Popover>
          <PopoverTrigger>First</PopoverTrigger>
          <PopoverContent>
            <button>in First</button>
          </PopoverContent>
        </Popover>
        <input aria-label="Name" />
      </>
    )
    fireEvent.click(screen.getByRole('button', { name: 'First' }))
    await waitFor(() => expect(screen.getByRole('button', { name: 'in First' })).toHaveFocus())
    fireEvent.keyDown(document.activeElement!, { key: 'Escape' })
    screen.getByRole('textbox', { name: 'Name' }).focus()
    await wait()
    expect(screen.getByRole('textbox', { name: 'Name' })).toHaveFocus()
  })

  it('its own way back does not take the focus from what came next either', async () => {
    function Page() {
      const [open, setOpen] = React.useState(false)
      const start = React.useRef<HTMLButtonElement>(null)
      return (
        <>
          <button ref={start} onClick={() => setOpen(true)}>
            Start
          </button>
          <input aria-label="Name" />
          <Sheet open={open} onOpenChange={setOpen}>
            <SheetContent onCloseAutoFocus={(e) => giveFocusBack(e, start.current)}>
              <SheetTitle>Surface</SheetTitle>
              <SheetDescription>text</SheetDescription>
            </SheetContent>
          </Sheet>
        </>
      )
    }
    render(<Page />)
    const start = screen.getByRole('button', { name: 'Start' })
    fireEvent.click(start)
    fireEvent.keyDown(await screen.findByRole('dialog'), { key: 'Escape' })
    screen.getByRole('textbox', { name: 'Name' }).focus()
    await wait()
    expect(screen.getByRole('textbox', { name: 'Name' })).toHaveFocus()

    fireEvent.click(start)
    fireEvent.keyDown(await screen.findByRole('dialog'), { key: 'Escape' })
    ;(document.activeElement as HTMLElement).blur()
    await wait()
    expect(start).toHaveFocus()
  })

  it('a surface that still holds the focus as it leaves is not something else', () => {
    render(
      <div data-testid="leaving">
        <button>inside</button>
      </div>
    )
    screen.getByRole('button', { name: 'inside' }).focus()
    const event = new Event('close', { cancelable: true })
    const leaving = screen.getByTestId('leaving')
    leaving.addEventListener('close', closeAutoFocus())
    leaving.dispatchEvent(event)
    expect(event.defaultPrevented).toBe(false)
  })

  it('a dialog opened by a button of a dialog: each goes back to its own button', async () => {
    const user = userEvent.setup()
    function T() {
      const [outer, setOuter] = React.useState(false)
      const [inner, setInner] = React.useState(false)
      return (
        <>
          <button onClick={() => setOuter(true)}>Open outer</button>
          <Dialog open={outer} onOpenChange={setOuter}>
            <DialogContent>
              <DialogTitle>Outer</DialogTitle>
              <DialogDescription>text</DialogDescription>
              <button onClick={() => setInner(true)}>Open inner</button>
              <Dialog open={inner} onOpenChange={setInner}>
                <DialogContent>
                  <DialogTitle>Inner</DialogTitle>
                  <DialogDescription>text</DialogDescription>
                </DialogContent>
              </Dialog>
            </DialogContent>
          </Dialog>
        </>
      )
    }
    render(<T />)
    const outer = screen.getByRole('button', { name: 'Open outer' })
    await user.click(outer)
    const inner = await screen.findByRole('button', { name: 'Open inner' })
    await user.click(inner)
    await screen.findByText('Inner')
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByText('Inner')).toBeNull())
    await waitFor(() => expect(inner).toHaveFocus())
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByText('Outer')).toBeNull())
    await waitFor(() => expect(outer).toHaveFocus())
  })
})
