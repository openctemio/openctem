/**
 * IconButton: the label is the accessible name and the tooltip's text, from
 * one string; the icon is all that shows.
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { X } from 'lucide-react'
import { IconButton } from '../icon-button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '../dropdown-menu'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

describe('IconButton', () => {
  it('is named by its label and is a square icon button', () => {
    render(
      <IconButton label="Close">
        <X />
      </IconButton>
    )
    const button = screen.getByRole('button', { name: 'Close' })
    expect(button.getAttribute('data-size')).toBe('icon')
    expect(button.textContent).toBe('')
  })

  it('shows the same label as its tooltip on keyboard focus', async () => {
    const user = userEvent.setup()
    render(
      <IconButton label="Refresh">
        <X />
      </IconButton>
    )
    await user.tab()
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Refresh' }))
    expect(await screen.findByRole('tooltip')).toHaveTextContent('Refresh')
  })

  it('passes clicks, size and variant through', async () => {
    const user = userEvent.setup()
    const onClick = vi.fn()
    render(
      <IconButton label="Remove alpha" size="icon-sm" variant="ghost" onClick={onClick}>
        <X />
      </IconButton>
    )
    const button = screen.getByRole('button', { name: 'Remove alpha' })
    expect(button.getAttribute('data-size')).toBe('icon-sm')
    expect(button.getAttribute('data-variant')).toBe('ghost')
    await user.click(button)
    expect(onClick).toHaveBeenCalledOnce()
  })

  it('has no tooltip when disabled or when asked not to, but keeps its name', () => {
    render(
      <>
        <IconButton label="Back" disabled>
          <X />
        </IconButton>
        <IconButton label="Open menu" tooltip={false}>
          <X />
        </IconButton>
      </>
    )
    expect(screen.getByRole('button', { name: 'Back' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Open menu' }).hasAttribute('data-state')).toBe(false)
  })

  it('works as a menu trigger', async () => {
    const user = userEvent.setup()
    render(
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <IconButton label="More actions" tooltip={false}>
            <X />
          </IconButton>
        </DropdownMenuTrigger>
        <DropdownMenuContent>
          <DropdownMenuItem>Edit</DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
    )
    await user.click(screen.getByRole('button', { name: 'More actions' }))
    expect(await screen.findByRole('menuitem', { name: 'Edit' })).toBeInTheDocument()
  })

  it('refuses a call without a label at compile time', () => {
    const props = { children: <X /> }
    // @ts-expect-error label is required
    const el = <IconButton {...props} />
    expect(el).toBeTruthy()
  })
})
