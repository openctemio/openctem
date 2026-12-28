/**
 * Closing a dialog or a sheet asks before typed text is lost
 * (server/docs/specs/dialogs-ask-before-text-is-lost.md).
 */
import { useState, type ReactNode } from 'react'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogBody,
  DialogClose,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Sheet, SheetBody, SheetContent, SheetHeader, SheetTitle } from '@/components/ui/sheet'
import { watchUnsavedInput } from '@/lib/unsaved-input'

const TITLE = 'Discard your changes?'
const question = () => screen.queryByText(TITLE)
const name = () => screen.getByLabelText('Name')

function Fields() {
  const [value, setValue] = useState('Web servers')
  return (
    <>
      <input aria-label="Name" value={value} onChange={(e) => setValue(e.target.value)} />
      <input aria-label="Find" type="search" />
      <input aria-label="Find an asset" role="searchbox" />
    </>
  )
}

function InDialog({ guard, children }: { guard?: boolean; children?: ReactNode }) {
  const [open, setOpen] = useState(true)
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogContent aria-describedby={undefined} guardUnsaved={guard}>
        <DialogHeader>
          <DialogTitle>Edit group</DialogTitle>
        </DialogHeader>
        <DialogBody>{children ?? <Fields />}</DialogBody>
        <DialogFooter>
          <DialogClose asChild>
            <Button variant="outline">Cancel</Button>
          </DialogClose>
          <Button onClick={() => setOpen(false)}>Save</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function InSheet() {
  const [open, setOpen] = useState(true)
  return (
    <Sheet open={open} onOpenChange={setOpen}>
      <SheetContent aria-describedby={undefined}>
        <SheetHeader>
          <SheetTitle>Edit group</SheetTitle>
        </SheetHeader>
        <SheetBody>
          <Fields />
        </SheetBody>
      </SheetContent>
    </Sheet>
  )
}

const closed = () => waitFor(() => expect(screen.queryByText('Edit group')).toBeNull())

describe('closing with typed text', () => {
  let stop = () => {}
  beforeEach(() => {
    stop = watchUnsavedInput()
  })
  afterEach(() => stop())

  const ways: [string, (user: ReturnType<typeof userEvent.setup>) => Promise<void>][] = [
    ['Escape', (user) => user.keyboard('{Escape}')],
    ['the close button', (user) => user.click(screen.getByRole('button', { name: 'Close' }))],
    [
      'a click outside',
      (user) => user.click(document.querySelector<HTMLElement>('[data-slot$="-overlay"]')!),
    ],
  ]

  for (const [kind, ui] of [
    ['a dialog', <InDialog key="d" />],
    ['a sheet', <InSheet key="s" />],
  ] as const) {
    it.each(ways)(`asks in ${kind}: %s`, async (_, close) => {
      const user = userEvent.setup({ pointerEventsCheck: 0 })
      render(ui)
      await user.type(name(), ' EU')
      await close(user)
      expect(await screen.findByText(TITLE)).toBeInTheDocument()
      await user.click(screen.getByRole('button', { name: 'Keep editing' }))
      await waitFor(() => expect(question()).toBeNull())
      expect(name()).toHaveValue('Web servers EU')
      await close(user)
      await user.click(await screen.findByRole('button', { name: 'Discard' }))
      await closed()
      expect(question()).toBeNull()
    })
  }

  it('closes at once on Cancel: pressing it is a decision', async () => {
    const user = userEvent.setup()
    render(<InDialog />)
    await user.type(name(), ' EU')
    await user.click(screen.getByRole('button', { name: 'Cancel' }))
    await closed()
    expect(question()).toBeNull()
  })

  it('closes at once when nothing was typed, or it was typed back', async () => {
    const user = userEvent.setup()
    render(<InDialog />)
    await user.type(name(), '!{Backspace}')
    await user.keyboard('{Escape}')
    await closed()
    expect(question()).toBeNull()
  })

  it('does not ask for a search text', async () => {
    const user = userEvent.setup()
    render(<InDialog />)
    await user.type(screen.getByLabelText('Find'), 'web')
    await user.type(screen.getByLabelText('Find an asset'), 'web')
    await user.keyboard('{Escape}')
    await closed()
  })

  it('does not ask when the form saved and closed itself', async () => {
    const user = userEvent.setup()
    render(<InDialog />)
    await user.type(name(), ' EU')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    await closed()
    expect(question()).toBeNull()
  })

  it('leaves the question to a form that asks by itself', async () => {
    const user = userEvent.setup()
    render(<InDialog guard={false} />)
    await user.type(name(), ' EU')
    await user.keyboard('{Escape}')
    await closed()
  })
})
