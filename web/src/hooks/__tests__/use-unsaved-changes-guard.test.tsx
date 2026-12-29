import { beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { installHistoryMoves } from '@/lib/history-moves'
import { heldByUnsavedChanges, useUnsavedChangesGuard } from '../use-unsaved-changes-guard'

// A plain anchor is what the guard intercepts. The path is in-app but not a
// real page, so the link lint rule (which asks for <Link> on real pages) has
// nothing to say about it.
const IN_APP = '/some-in-app-page?x=1'

function Page({ dirty, onBlocked }: { dirty: boolean; onBlocked: (href: string) => void }) {
  useUnsavedChangesGuard(dirty, onBlocked)
  return (
    <>
      <a href={IN_APP}>in app</a>
      <a href="/..//other.example/x">dotted</a>
      <a href="https://other.example/">outside</a>
      <a href="/new-tab" target="_blank">
        new tab
      </a>
    </>
  )
}

describe('useUnsavedChangesGuard', () => {
  it('holds in-app links while dirty', () => {
    const onBlocked = vi.fn()
    render(<Page dirty onBlocked={onBlocked} />)
    const ev = fireEvent.click(screen.getByText('in app'))
    expect(ev).toBe(false) // default prevented
    expect(onBlocked).toHaveBeenCalledWith(IN_APP)
  })

  it('hands on a page of this site only', () => {
    const onBlocked = vi.fn()
    render(<Page dirty onBlocked={onBlocked} />)
    fireEvent.click(screen.getByText('dotted'))
    expect(onBlocked).toHaveBeenCalledWith('/')
  })

  it('lets other links and clean pages through', () => {
    const onBlocked = vi.fn()
    const { rerender } = render(<Page dirty onBlocked={onBlocked} />)
    fireEvent.click(screen.getByText('outside'))
    fireEvent.click(screen.getByText('new tab'))
    fireEvent.click(screen.getByText('in app'), { ctrlKey: true })
    expect(onBlocked).not.toHaveBeenCalled()
    rerender(<Page dirty={false} onBlocked={onBlocked} />)
    fireEvent.click(screen.getByText('in app'))
    expect(onBlocked).not.toHaveBeenCalled()
  })

  it('closes the menu a held link sits in', async () => {
    const onBlocked = vi.fn()
    render(
      <>
        <Page dirty onBlocked={onBlocked} />
        <DropdownMenu>
          <DropdownMenuTrigger>more</DropdownMenuTrigger>
          <DropdownMenuContent>
            <DropdownMenuItem asChild>
              <a href={IN_APP}>details</a>
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </>
    )
    await userEvent.click(screen.getByText('more'))
    await userEvent.click(await screen.findByRole('menuitem', { name: 'details' }))
    expect(onBlocked).toHaveBeenCalledWith(IN_APP)
    await waitFor(() => expect(screen.queryByRole('menu')).toBeNull())
  })

  it('asks the browser before unload while dirty', () => {
    render(<Page dirty onBlocked={() => {}} />)
    const e = new Event('beforeunload', { cancelable: true })
    window.dispatchEvent(e)
    expect(e.defaultPrevented).toBe(true)
  })
})

describe('the browser Back button', () => {
  const heard = vi.fn()
  const back = async () => {
    await act(async () => {
      window.history.back()
      await new Promise((r) => setTimeout(r, 50))
    })
  }
  beforeEach(() => {
    heard.mockClear()
    window.history.pushState(null, '', '/first?a=1')
    window.history.pushState(null, '', '/editor')
  })

  it('stays on the page and asks; the router never hears of the move', async () => {
    // As in the app: installed before the router, which listens before the
    // page does. Chromium tells them in that order whatever their phase, so
    // the router listens in the same phase here.
    installHistoryMoves()
    window.addEventListener('popstate', heard, true)
    const onBlocked = vi.fn()
    render(<Page dirty onBlocked={onBlocked} />)
    await back()
    await waitFor(() => expect(window.location.pathname).toBe('/editor'))
    expect(onBlocked).toHaveBeenCalledTimes(1)
    expect(onBlocked).toHaveBeenCalledWith('/first?a=1')
    expect(heard).not.toHaveBeenCalled()
    // And again: one question per press.
    await back()
    await waitFor(() => expect(window.location.pathname).toBe('/editor'))
    expect(onBlocked).toHaveBeenCalledTimes(2)
    window.removeEventListener('popstate', heard, true)
  })

  it('goes back at once when nothing is unsaved', async () => {
    const onBlocked = vi.fn()
    render(<Page dirty={false} onBlocked={onBlocked} />)
    await back()
    expect(window.location.pathname).toBe('/first')
    expect(onBlocked).not.toHaveBeenCalled()
  })
})

describe('heldByUnsavedChanges', () => {
  it('asks the page on screen before a move made in code', () => {
    const onBlocked = vi.fn()
    expect(heldByUnsavedChanges(IN_APP)).toBe(false)
    const { rerender, unmount } = render(<Page dirty onBlocked={onBlocked} />)
    expect(heldByUnsavedChanges(IN_APP)).toBe(true)
    expect(onBlocked).toHaveBeenCalledWith(IN_APP)
    // The page itself is not a move.
    expect(heldByUnsavedChanges(window.location.pathname + window.location.search)).toBe(false)
    rerender(<Page dirty={false} onBlocked={onBlocked} />)
    expect(heldByUnsavedChanges(IN_APP)).toBe(false)
    rerender(<Page dirty onBlocked={onBlocked} />)
    unmount()
    expect(heldByUnsavedChanges(IN_APP)).toBe(false)
  })
})
