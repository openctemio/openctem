import * as React from 'react'
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, fireEvent, render, renderHook, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { KeyRound, Trash2 } from 'lucide-react'

import { Dialog, DialogContent, DialogTitle } from '@/components/ui/dialog'
import { giveFocusBack } from '@/components/ui/focus-return'
import {
  DetailHeader,
  DetailSheet,
  DetailSheetFooter,
  DetailTabs,
  useDetailTab,
  type DetailMenuItem,
} from '../detail-sheet-layout'

// The phone drawer loads on demand in the app; these tests render it at once.
vi.mock('next/dynamic', async () => {
  const phone = await import('../detail-sheet-phone')
  const actual = await vi.importActual<typeof import('next/dynamic')>('next/dynamic')
  return {
    default: (loader: () => Promise<unknown>, options?: object) =>
      String(loader).includes('detail-sheet-phone')
        ? phone.PhoneDrawer
        : actual.default(loader as never, options as never),
  }
})

function renderSheet(props: Partial<React.ComponentProps<typeof DetailHeader>> = {}) {
  const onClose = vi.fn()
  render(
    <DetailSheet
      open
      onOpenChange={() => {}}
      header={<DetailHeader title="dmz-scanner-01" onClose={onClose} {...props} />}
      tabs={
        <DetailTabs
          tabs={[
            { value: 'overview', label: 'Overview' },
            { value: 'jobs', label: 'Jobs' },
          ]}
          value="overview"
          onValueChange={() => {}}
        />
      }
      panel="overview"
    >
      <p>Body</p>
    </DetailSheet>
  )
  return { onClose }
}

describe('DetailHeader full page link', () => {
  it('renders an Open full page link with the right href', () => {
    renderSheet({ fullPageHref: '/assets/abc' })
    const link = screen.getByRole('link', { name: 'Open full page' })
    expect(link).toHaveAttribute('href', '/assets/abc')
  })

  it('also lists it in the more menu', async () => {
    renderSheet({
      fullPageHref: '/assets/abc',
      menu: [{ label: 'Rotate key', onSelect: vi.fn() }],
    })
    await userEvent.click(screen.getByRole('button', { name: 'More actions' }))
    const item = await screen.findByRole('menuitem', { name: 'Open full page' })
    expect(item).toHaveAttribute('href', '/assets/abc')
  })

  it('has no menu of its own when the link is the only entry', () => {
    renderSheet({ fullPageHref: '/assets/abc' })
    expect(screen.queryByRole('button', { name: 'More actions' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Open full page' })).toBeNull()
    expect(screen.getAllByRole('link', { name: 'Open full page' })).toHaveLength(1)
  })

  it('has no link without fullPageHref', () => {
    renderSheet()
    expect(screen.queryByRole('link', { name: 'Open full page' })).toBeNull()
  })
})

describe('DetailSheet + DetailHeader', () => {
  it('is a dialog named by the title, with the body as the tab panel', () => {
    renderSheet()
    expect(screen.getByRole('dialog', { name: 'dmz-scanner-01' })).toBeInTheDocument()
    expect(screen.getByRole('tabpanel', { name: 'overview' })).toHaveTextContent('Body')
  })

  it('wraps a long title instead of cutting it', () => {
    const long = 'a-very-long-sensor-name-that-is-the-only-identifier-on-screen-'.repeat(3)
    renderSheet({ title: long })
    const title = screen.getByRole('heading', { name: long })
    expect(title.className).toContain('break-words')
    expect(title.className).not.toContain('truncate')
  })

  it('lays the meta parts out without a separator glyph and skips empty ones', () => {
    renderSheet({ meta: ['Scanner', 'Long-running', null, '', '10.0.0.5'] })
    const line = document.querySelector('[data-slot="meta-line"]') as HTMLElement
    // The dialog is described by the line; the parts are separate elements
    // and the only text between them is a visually hidden comma.
    expect(line.id).not.toBe('')
    expect(screen.getByRole('dialog').getAttribute('aria-describedby')).toBe(line.id)
    expect(line.textContent).toBe('Scanner, Long-running, 10.0.0.5')
    expect(line.textContent).not.toMatch(/[\u00b7\u2022]/)
    expect(line.className).not.toContain('truncate')
  })

  it('ends the meta line with the actions, never a row of their own', () => {
    renderSheet({ meta: ['Scanner', '10.0.0.5'], actions: <button>Edit</button> })
    const line = document.querySelector('[data-slot="detail-header-line"]') as HTMLElement
    expect(within(line).getByText('Scanner')).toBeInTheDocument()
    expect(within(line).getByRole('button', { name: 'Edit' })).toBeInTheDocument()
  })

  it('moves the badges under the title beside the actions when there is no meta line', () => {
    renderSheet({ badges: <span>Active</span>, actions: <button>Edit</button> })
    const line = document.querySelector('[data-slot="detail-header-line"]') as HTMLElement
    expect(within(line).getByText('Active')).toBeInTheDocument()
    expect(within(line).getByRole('button', { name: 'Edit' })).toBeInTheDocument()
  })

  it('puts the actions beside the header icons when there is nothing under the title', () => {
    renderSheet({ actions: <button>Edit</button> })
    expect(document.querySelector('[data-slot="detail-header-line"]')).toBeNull()
    const header = document.querySelector('[data-slot="detail-header"]') as HTMLElement
    const close = within(header).getByRole('button', { name: 'Close' })
    expect(close.parentElement).toContainElement(
      within(header).getByRole('button', { name: 'Edit' })
    )
  })

  it('keeps the meta line under the title without actions', () => {
    renderSheet({ badges: <span>Active</span>, meta: ['Scanner'] })
    expect(document.querySelector('[data-slot="detail-header-line"]')).toBeNull()
    expect(screen.getByText('Active')).toBeInTheDocument()
  })

  // 24px title line + 2 x 4px = the 32px buttons; + 2 x 6px = the 36px ones of a phone.
  it('centres the first line of the title on the header icons', () => {
    renderSheet({ badges: <span>Active</span>, meta: ['Scanner'] })
    const box = document.querySelector('[data-slot="detail-header-title"]') as HTMLElement
    expect(box).toHaveTextContent(/^dmz-scanner-01$/)
    expect(box).toHaveClass('py-1', 'max-md:py-1.5')
    expect(screen.getByRole('heading', { name: 'dmz-scanner-01' })).toHaveClass('text-section')
    const header = document.querySelector('[data-slot="detail-header"]') as HTMLElement
    expect(within(header).getByRole('button', { name: 'Close' })).toHaveClass(
      'size-8',
      'max-md:size-control-touch'
    )
  })

  it('closes from the close button', async () => {
    const { onClose } = renderSheet()
    // The Sheet's built-in close button is hidden by CSS; ours is in the header.
    const header = document.querySelector('[data-slot="detail-header"]') as HTMLElement
    await userEvent.click(within(header).getByRole('button', { name: 'Close' }))
    expect(onClose).toHaveBeenCalled()
  })

  it('has no ⋯ menu without items', () => {
    renderSheet({ menu: [] })
    expect(screen.queryByRole('button', { name: 'More actions' })).not.toBeInTheDocument()
  })

  it('lists menu items, destructive ones in the destructive colour after a divider', async () => {
    const rotate = vi.fn()
    const menu: DetailMenuItem[] = [
      { label: 'Rotate key', icon: KeyRound, onSelect: rotate },
      {
        label: 'Delete',
        icon: Trash2,
        destructive: true,
        separatorBefore: true,
        onSelect: vi.fn(),
      },
    ]
    renderSheet({ menu })
    await userEvent.click(screen.getByRole('button', { name: 'More actions' }))
    expect(await screen.findByRole('menuitem', { name: 'Delete' })).toHaveAttribute(
      'data-variant',
      'destructive'
    )
    expect(screen.getByRole('separator')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('menuitem', { name: 'Rotate key' }))
    expect(rotate).toHaveBeenCalled()
  })
})

describe('DetailTabs', () => {
  it('changes tab with the arrow keys', async () => {
    const onChange = vi.fn()
    render(
      <DetailTabs
        tabs={[
          { value: 'overview', label: 'Overview' },
          { value: 'jobs', label: 'Jobs' },
        ]}
        value="overview"
        onValueChange={onChange}
      />
    )
    screen.getByRole('tab', { name: 'Overview' }).focus()
    await userEvent.keyboard('{ArrowRight}')
    expect(onChange).toHaveBeenCalledWith('jobs')
  })
})

describe('useDetailTab', () => {
  beforeEach(() => window.history.replaceState(null, '', '/sensors'))

  it('starts on the first tab and writes others to the URL', () => {
    const { result } = renderHook(() => useDetailTab('view', ['overview', 'jobs'] as const))
    expect(result.current[0]).toBe('overview')
    act(() => result.current[1]('jobs'))
    expect(new URLSearchParams(window.location.search).get('view')).toBe('jobs')
  })

  it('ignores a value that names no tab', () => {
    window.history.replaceState(null, '', '/sensors?view=bogus')
    const { result } = renderHook(() => useDetailTab('view', ['overview', 'jobs'] as const))
    expect(result.current[0]).toBe('overview')
  })

  // Radix <Tabs> is controlled; re-selecting the active tab would rewrite the URL
  // and a subscriber would reflect it back onto `value` — a feedback loop. The
  // setter must be a no-op when the value is already active.
  it('does not write the URL when the active tab is set again', () => {
    window.history.replaceState(null, '', '/sensors?view=jobs')
    let dispatches = 0
    const bump = () => (dispatches += 1)
    window.addEventListener('openctem:url-params-changed', bump)
    const { result } = renderHook(() => useDetailTab('view', ['overview', 'jobs'] as const))
    act(() => result.current[1]('jobs'))
    window.removeEventListener('openctem:url-params-changed', bump)
    expect(dispatches).toBe(0)
    expect(new URLSearchParams(window.location.search).get('view')).toBe('jobs')
  })
})

describe('DetailSheet on phones', () => {
  const desktopWidth = window.innerWidth
  beforeEach(() => {
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: 390 })
  })
  afterEach(() => {
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: desktopWidth })
  })

  function PhoneSheet({
    panel,
    phoneHeight,
    bodyRef,
  }: {
    panel?: string
    phoneHeight?: 'auto' | 'full'
    bodyRef?: React.Ref<HTMLDivElement>
  }) {
    return (
      <DetailSheet
        open
        onOpenChange={() => {}}
        header={<DetailHeader title="dmz-scanner-01" onClose={() => {}} />}
        panel={panel}
        phoneHeight={phoneHeight}
        bodyRef={bodyRef}
      >
        <p>Body of {panel}</p>
      </DetailSheet>
    )
  }

  const sheet = () => document.querySelector('[data-slot="detail-sheet"]') as HTMLElement
  const body = () => document.querySelector('[data-slot="detail-sheet-body"]') as HTMLElement

  it('is a bottom sheet of one fixed height by default', () => {
    render(<PhoneSheet panel="overview" />)
    expect(sheet()).toHaveClass('h-[92svh]', 'rounded-t-2xl')
    expect(sheet()).not.toHaveClass('max-h-[92svh]')
    // Clear of the iPhone home indicator.
    expect(sheet()).toHaveClass('pb-[env(safe-area-inset-bottom)]')
  })

  it('grows with its content only when asked to', () => {
    render(<PhoneSheet phoneHeight="auto" />)
    expect(sheet()).toHaveClass('max-h-[92svh]')
    expect(sheet()).not.toHaveClass('h-[92svh]')
  })

  it('starts a new tab at the top of the body', () => {
    const { rerender } = render(<PhoneSheet panel="overview" />)
    body().scrollTop = 480
    rerender(<PhoneSheet panel="overview" />)
    expect(body().scrollTop).toBe(480)
    rerender(<PhoneSheet panel="jobs" />)
    expect(body().scrollTop).toBe(0)
  })

  it('is a swipeable drawer with a grabber, still a dialog named by its title', () => {
    render(<PhoneSheet panel="overview" />)
    expect(sheet()).toHaveAttribute('data-vaul-drawer-direction', 'bottom')
    expect(screen.getByRole('dialog', { name: 'dmz-scanner-01' })).toBe(sheet())
    // The grabber is decorative; the Close button is the accessible way out.
    const handle = sheet().querySelector('[data-vaul-handle]') as HTMLElement
    expect(handle).toHaveAttribute('aria-hidden', 'true')
    expect(handle.querySelector('[data-vaul-handle-hitarea]')).not.toBeNull()
  })

  it('focuses the sheet itself on open, so no keyboard slides up', () => {
    render(<PhoneSheet panel="overview" />)
    expect(document.activeElement).toBe(sheet())
  })

  it('closes with Esc and from the 44px Close button', async () => {
    const onOpenChange = vi.fn()
    const onClose = vi.fn()
    render(
      <DetailSheet
        open
        onOpenChange={onOpenChange}
        header={<DetailHeader title="x" onClose={onClose} />}
      />
    )
    const close = screen.getByRole('button', { name: 'Close' })
    // 32px button, 44x44 hit area from ::after.
    expect(close).toHaveClass('size-8', 'after:absolute', 'after:-inset-1.5')
    await userEvent.click(close)
    expect(onClose).toHaveBeenCalled()
    await userEvent.keyboard('{Escape}')
    expect(onOpenChange).toHaveBeenCalledWith(false)
  })

  it('returns focus to the control that opened it', async () => {
    function Opener() {
      const [open, setOpen] = React.useState(false)
      return (
        <>
          <button onClick={() => setOpen(true)}>Open details</button>
          <DetailSheet
            open={open}
            onOpenChange={setOpen}
            header={<DetailHeader title="x" onClose={() => setOpen(false)} />}
          />
        </>
      )
    }
    render(<Opener />)
    const button = screen.getByRole('button', { name: 'Open details' })
    await userEvent.click(button)
    expect(document.activeElement).toBe(sheet())
    await userEvent.keyboard('{Escape}')
    await vi.waitFor(() => expect(document.activeElement).toBe(button))
  })

  it('leaves the focus to a field the person went on to while it was leaving', async () => {
    function Page() {
      const [open, setOpen] = React.useState(false)
      return (
        <>
          <button onClick={() => setOpen(true)}>Open details</button>
          <input aria-label="Question" />
          <DetailSheet
            open={open}
            onOpenChange={setOpen}
            header={<DetailHeader title="x" onClose={() => setOpen(false)} />}
          />
        </>
      )
    }
    render(<Page />)
    await userEvent.click(screen.getByRole('button', { name: 'Open details' }))
    // Not userEvent: the field is focused before the drawer gives the focus back.
    fireEvent.keyDown(sheet(), { key: 'Escape' })
    const field = screen.getByLabelText('Question')
    field.focus()
    await act(() => new Promise((done) => setTimeout(done, 50)))
    expect(document.activeElement).toBe(field)
  })

  it('opened from a dialog, gives the focus back to its button there', async () => {
    function Page() {
      const [outer, setOuter] = React.useState(false)
      const [open, setOpen] = React.useState(false)
      return (
        <>
          <button onClick={() => setOuter(true)}>Open outer</button>
          <Dialog open={outer} onOpenChange={setOuter}>
            <DialogContent>
              <DialogTitle>Outer</DialogTitle>
              <button onClick={() => setOpen(true)}>Open details</button>
            </DialogContent>
          </Dialog>
          <DetailSheet
            open={open}
            onOpenChange={setOpen}
            header={<DetailHeader title="x" onClose={() => setOpen(false)} />}
          />
        </>
      )
    }
    render(<Page />)
    await userEvent.click(screen.getByRole('button', { name: 'Open outer' }))
    const button = screen.getByRole('button', { name: 'Open details' })
    await userEvent.click(button)
    await vi.waitFor(() => expect(document.activeElement).toBe(sheet()))
    await userEvent.keyboard('{Escape}')
    await vi.waitFor(() => expect(document.activeElement).toBe(button))
  })

  it.each(['by itself', 'by its own way back'])(
    'a dialog opened from it gives the focus back to its button inside, %s',
    async (how) => {
      function Page() {
        const [open, setOpen] = React.useState(false)
        const [dialog, setDialog] = React.useState(false)
        const start = React.useRef<HTMLButtonElement>(null)
        return (
          <>
            <button onClick={() => setOpen(true)}>Open details</button>
            <DetailSheet
              open={open}
              onOpenChange={setOpen}
              header={<DetailHeader title="x" onClose={() => setOpen(false)} />}
            >
              <button ref={start} onClick={() => setDialog(true)}>
                Watchers
              </button>
            </DetailSheet>
            <Dialog open={dialog} onOpenChange={setDialog}>
              <DialogContent
                onCloseAutoFocus={
                  how === 'by itself' ? undefined : (e) => giveFocusBack(e, start.current)
                }
              >
                <DialogTitle>People</DialogTitle>
              </DialogContent>
            </Dialog>
          </>
        )
      }
      render(<Page />)
      await userEvent.click(screen.getByRole('button', { name: 'Open details' }))
      const button = screen.getByRole('button', { name: 'Watchers' })
      await userEvent.click(button)
      const dialog = await screen.findByRole('dialog', { name: 'People' })
      await vi.waitFor(() => expect(dialog.contains(document.activeElement)).toBe(true))
      await userEvent.keyboard('{Escape}')
      await vi.waitFor(() => expect(document.activeElement).toBe(button))
      expect(sheet()).toBeInTheDocument()
    }
  )

  it('never drags from a field or the footer', () => {
    render(
      <DetailSheet
        open
        onOpenChange={() => {}}
        header={<DetailHeader title="x" onClose={() => {}} />}
        footer={<button>Send</button>}
      >
        <input aria-label="Search" />
        <textarea aria-label="Note" />
        <p>Plain text</p>
      </DetailSheet>
    )
    const search = screen.getByRole('textbox', { name: 'Search' })
    const note = screen.getByRole('textbox', { name: 'Note' })
    const text = screen.getByText('Plain text')
    for (const el of [search, note, text]) {
      el.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true }))
    }
    expect(search).toHaveAttribute('data-vaul-no-drag')
    expect(note).toHaveAttribute('data-vaul-no-drag')
    // Plain content drags the sheet (when the body is at its top).
    expect(text.closest('[data-vaul-no-drag]')).toBeNull()
    expect(
      screen.getByRole('button', { name: 'Send' }).closest('[data-vaul-no-drag]')
    ).not.toBeNull()
  })

  it('still hands the body to a caller that manages its scroll', () => {
    const ref = React.createRef<HTMLDivElement>()
    const { unmount } = render(<PhoneSheet panel="overview" bodyRef={ref} />)
    expect(ref.current).toBe(body())
    unmount()
    const fn = vi.fn()
    render(<PhoneSheet bodyRef={fn} />)
    expect(fn).toHaveBeenCalledWith(body())
  })
})

describe('DetailSheet on larger screens', () => {
  it('is the full-height side drawer, untouched by the phone height', () => {
    render(
      <DetailSheet
        open
        onOpenChange={() => {}}
        header={<DetailHeader title="x" onClose={() => {}} />}
      />
    )
    const el = document.querySelector('[data-slot="detail-sheet"]') as HTMLElement
    // Top to bottom of the screen (ending above the on-screen keyboard, if any).
    expect(el).toHaveClass('top-0', 'bottom-[var(--modal-kb,0px)]', 'sm:max-w-xl')
    expect(el).not.toHaveAttribute('data-vaul-drawer')
    expect(el).not.toHaveClass('h-[92svh]')
    expect(el).not.toHaveClass('max-h-[92svh]')
  })
})

describe('DetailSheetFooter', () => {
  function Sheet({ long }: { long: boolean }) {
    return (
      <DetailSheet
        open
        onOpenChange={() => {}}
        header={<DetailHeader title="x" onClose={() => {}} />}
        panel="findings"
      >
        {long ? (
          <ul>
            {Array.from({ length: 50 }, (_, i) => (
              <li key={i}>row {i}</li>
            ))}
          </ul>
        ) : null}
        <DetailSheetFooter>
          <button>View all findings (2)</button>
        </DetailSheetFooter>
      </DetailSheet>
    )
  }

  it.each([false, true])('pins the action outside the scrolling body (long list: %s)', (long) => {
    render(<Sheet long={long} />)
    const link = screen.getByRole('button', { name: 'View all findings (2)' })
    const footer = link.closest('[data-slot="detail-sheet-footer"]') as HTMLElement
    expect(footer).not.toBeNull()
    expect(footer).toHaveClass('border-t')
    // Not inside the scroll area, so it never scrolls away or floats mid-sheet.
    expect(link.closest('[data-slot="detail-sheet-body"]')).toBeNull()
    // After the body in document order: last in the focus order too.
    const body = document.querySelector('[data-slot="detail-sheet-body"]') as HTMLElement
    expect(body.compareDocumentPosition(footer) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })

  it('renders in place outside a DetailSheet', () => {
    render(
      <DetailSheetFooter>
        <button>Open</button>
      </DetailSheetFooter>
    )
    expect(screen.getByRole('button', { name: 'Open' })).toBeInTheDocument()
  })
})
