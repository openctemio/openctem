import { describe, expect, it } from 'vitest'
import { act, render, screen, waitFor } from '@testing-library/react'
import userEvent, { PointerEventsCheckLevel } from '@testing-library/user-event'
import { useState } from 'react'

import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '../dropdown-menu'
import { Popover, PopoverContent, PopoverTrigger } from '../popover'
import { Sheet, SheetContent, SheetTitle } from '../sheet'
import { Tooltip, TooltipContent, TooltipTrigger } from '../tooltip'

// server/docs/specs/popup-motion.md, R4.

const Menu = () => (
  <DropdownMenu>
    <Tooltip>
      <TooltipTrigger asChild>
        <DropdownMenuTrigger>Create</DropdownMenuTrigger>
      </TooltipTrigger>
      <TooltipContent>The label</TooltipContent>
    </Tooltip>
    <DropdownMenuContent>
      <DropdownMenuItem>A scan</DropdownMenuItem>
    </DropdownMenuContent>
  </DropdownMenu>
)

const Pop = () => (
  <Popover>
    <Tooltip>
      <TooltipTrigger asChild>
        <PopoverTrigger>Create</PopoverTrigger>
      </TooltipTrigger>
      <TooltipContent>The label</TooltipContent>
    </Tooltip>
    <PopoverContent>
      <button type="button">A scan</button>
    </PopoverContent>
  </Popover>
)

/** Opened by the page's own state, as the list's Filters sheet is. */
function Filters() {
  const [open, setOpen] = useState(false)
  return (
    <>
      <Tooltip>
        <TooltipTrigger onClick={() => setOpen(true)}>Create</TooltipTrigger>
        <TooltipContent>The label</TooltipContent>
      </Tooltip>
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent aria-describedby={undefined}>
          <SheetTitle>Filters</SheetTitle>
        </SheetContent>
      </Sheet>
    </>
  )
}

// Hidden from the page while a modal menu or sheet is open.
const button = () => screen.getByRole('button', { name: 'Create', hidden: true })
const settle = () => act(() => new Promise((done) => setTimeout(done, 50)))

describe('the tooltip of a button whose popup closes', () => {
  it.each([
    ['menu', Menu],
    ['popover', Pop],
    ['sheet', Filters],
  ])('stays closed when the focus comes back from a %s', async (_kind, Case) => {
    // A modal surface takes the page out of the pointer's reach.
    const user = userEvent.setup({ pointerEventsCheck: PointerEventsCheckLevel.Never })
    render(<Case />)
    await user.click(button())
    await user.unhover(button())
    await waitFor(() => expect(button()).not.toHaveFocus())
    await user.keyboard('{Escape}')
    await waitFor(() => expect(button()).toHaveFocus())
    await settle()
    expect(screen.queryByRole('tooltip')).toBeNull()

    // The keyboard still opens it.
    await user.tab()
    await user.tab({ shift: true })
    expect(button()).toHaveFocus()
    expect(await screen.findByRole('tooltip')).toHaveTextContent('The label')
  })

  it('stays closed after a press on the sheet’s Close button', async () => {
    const user = userEvent.setup()
    render(<Filters />)
    await user.click(button())
    await user.click(screen.getByRole('button', { name: 'Close' }))
    await waitFor(() => expect(button()).toHaveFocus())
    await settle()
    expect(screen.queryByRole('tooltip')).toBeNull()
  })
})
