/**
 * One filled button per screen (acceptance review 2026-11-18, K10): an empty
 * state's action was filled beside the page header's filled main action
 * ("New group" twice on Asset groups, "New workflow" and "Create workflow" on
 * Automations). The empty state's action is filled only when no other filled
 * button is shown; otherwise it is an outline button. Without a header main
 * action it stays filled (Findings first run: "Run a scan").
 */
import * as React from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import type { ColumnDef } from '@tanstack/react-table'
import { Inbox } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogTitle, DialogTrigger } from '@/components/ui/dialog'
import { EmptyState } from '../empty-state'
import { DataTable } from '../data-table'

// jsdom has no layout: every element counts as drawn on the screen.
const proto = Element.prototype
const saved = {
  rects: Object.getOwnPropertyDescriptor(proto, 'getClientRects'),
  box: Object.getOwnPropertyDescriptor(proto, 'getBoundingClientRect'),
}
beforeEach(() => {
  Object.defineProperty(proto, 'getClientRects', {
    configurable: true,
    value: () => [{ top: 10, bottom: 46, height: 36 }],
  })
  Object.defineProperty(proto, 'getBoundingClientRect', {
    configurable: true,
    value: () => ({ top: 10, bottom: 46, height: 36, left: 0, right: 100, width: 100 }),
  })
})
afterEach(() => {
  if (saved.rects) Object.defineProperty(proto, 'getClientRects', saved.rects)
  if (saved.box) Object.defineProperty(proto, 'getBoundingClientRect', saved.box)
  vi.restoreAllMocks()
})

const variantOf = (name: string) =>
  screen.getByRole('button', { name }).getAttribute('data-variant')

/** A permission wrapper such as `Can`: the button sits in its children. */
function Gate({ children }: { children: React.ReactNode }) {
  return <>{children}</>
}

describe('one filled button per screen', () => {
  it('draws the empty state action as an outline button beside the header main action', () => {
    render(
      <>
        <Button>New group</Button>
        <EmptyState
          icon={Inbox}
          title="No groups yet"
          action={
            <Gate>
              <Button>Create group</Button>
            </Gate>
          }
        />
      </>
    )
    expect(variantOf('New group')).toBe('default')
    expect(variantOf('Create group')).toBe('outline')
  })

  it('keeps the empty state action filled when the page shows no other filled button', () => {
    render(
      <>
        <Button variant="outline">Export</Button>
        <EmptyState icon={Inbox} title="No findings yet" action={<Button>Run a scan</Button>} />
      </>
    )
    expect(variantOf('Run a scan')).toBe('default')
  })

  it('does the same for a list whose empty block is the page own', () => {
    const columns: ColumnDef<{ id: string }>[] = [{ accessorKey: 'id', header: 'Id' }]
    render(
      <>
        <Button>New workflow</Button>
        <DataTable
          columns={columns}
          data={[]}
          emptyState={{
            nothingYet: (
              <div>
                <p>No workflows yet</p>
                <Button variant="signal">Create workflow</Button>
              </div>
            ),
          }}
        />
      </>
    )
    expect(variantOf('New workflow')).toBe('default')
    expect(variantOf('Create workflow')).toBe('outline')
  })

  it('warns outside production when a filled action it cannot reach stays filled', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    function OwnButton() {
      return <Button>Create group</Button>
    }
    render(
      <>
        <Button>New group</Button>
        <EmptyState icon={Inbox} title="No groups yet" action={<OwnButton />} />
      </>
    )
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('One filled button per screen'))
  })
})

/** An action that owns its dialog, as "New schedule" on Reports does. */
function NewItemDialog() {
  const [open, setOpen] = React.useState(false)
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button>New item</Button>
      </DialogTrigger>
      <DialogContent aria-describedby={undefined}>
        <DialogTitle>New item</DialogTitle>
        <Button>Create</Button>
      </DialogContent>
    </Dialog>
  )
}

describe('the action keeps its state when its look changes', () => {
  const columns: ColumnDef<{ id: string }>[] = [{ accessorKey: 'id', header: 'Id' }]
  const places: [string, (action: React.ReactNode) => React.ReactNode][] = [
    ['an empty state', (a) => <EmptyState icon={Inbox} title="Nothing yet" action={a} />],
    [
      'the empty block of a list',
      (a) => (
        <DataTable
          columns={columns}
          data={[]}
          emptyState={{
            nothingYet: (
              <div>
                <p>Nothing yet</p>
                {a}
              </div>
            ),
          }}
        />
      ),
    ],
  ]

  it.each(places)('opens the dialog of an action in %s, and it stays open', async (_, place) => {
    vi.spyOn(console, 'warn').mockImplementation(() => {})
    render(
      place(
        <Gate>
          <NewItemDialog />
        </Gate>
      )
    )
    fireEvent.click(screen.getByRole('button', { name: 'New item' }))
    // The dialog's own filled button is now on the screen.
    await new Promise((done) => setTimeout(done, 50))
    expect(screen.getByRole('dialog', { name: 'New item' })).toBeInTheDocument()
  })

  it.each(places)('does not mount the action in %s a second time', async (_, place) => {
    const mounted = vi.fn()
    function Counted() {
      React.useEffect(() => mounted(), [])
      return <span>counted</span>
    }
    const page = (header: boolean) => (
      <>
        {header ? <Button>New group</Button> : null}
        {place(
          <Gate>
            <Counted />
            <Button>Create group</Button>
          </Gate>
        )}
      </>
    )
    const { rerender } = render(page(false))
    expect(variantOf('Create group')).toBe('default')
    rerender(page(true))
    await waitFor(() => expect(variantOf('Create group')).toBe('outline'))
    rerender(page(false))
    await waitFor(() => expect(variantOf('Create group')).toBe('default'))
    expect(mounted).toHaveBeenCalledTimes(1)
  })

  it('hands a component its text and its render function as they are', () => {
    function Kind({ children }: { children: unknown }) {
      return <span>{`child is a ${typeof children}`}</span>
    }
    for (const header of [false, true]) {
      const { unmount } = render(
        <>
          {header ? <Button>New group</Button> : null}
          <EmptyState
            icon={Inbox}
            title="Nothing yet"
            action={
              <div>
                <Kind>text</Kind>
                <Kind>{() => null}</Kind>
              </div>
            }
          />
        </>
      )
      expect(screen.getByText('child is a string')).toBeInTheDocument()
      expect(screen.getByText('child is a function')).toBeInTheDocument()
      unmount()
    }
  })

  it('keeps a trigger that takes exactly one child', () => {
    render(
      <>
        <Button>New group</Button>
        <EmptyState
          icon={Inbox}
          title="No groups yet"
          action={
            <Dialog>
              <DialogTrigger asChild>
                <Button>Create group</Button>
              </DialogTrigger>
            </Dialog>
          }
        />
      </>
    )
    expect(variantOf('Create group')).toBe('outline')
  })
})
