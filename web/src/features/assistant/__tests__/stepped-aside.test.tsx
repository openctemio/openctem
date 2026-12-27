import { beforeEach, describe, expect, it, vi } from 'vitest'
import { act, render, screen } from '@testing-library/react'

// The button steps aside on a phone (server/docs/specs/in-product-assistant.md,
// R17, scenario 60).

let pathname = '/a'
vi.mock('next/navigation', () => ({ usePathname: () => pathname }))

import { useSteppedAside } from '../lib/use-stepped-aside'

function Button({ active }: { active: boolean }) {
  return <output>{useSteppedAside(active) ? 'aside' : 'there'}</output>
}

const Page = ({ active = true }: { active?: boolean }) => (
  <>
    <div data-testid="page" />
    <div data-testid="small" />
    <div role="dialog">
      <div data-testid="in-dialog" />
    </div>
    <Button active={active} />
  </>
)

function scroll(id: string, top: number) {
  const el = screen.getByTestId(id)
  act(() => {
    el.scrollTop = top
    el.dispatchEvent(new Event('scroll'))
  })
}
const size = (id: string, client: number, height: number) =>
  Object.defineProperties(screen.getByTestId(id), {
    clientHeight: { value: client, configurable: true },
    scrollHeight: { value: height, configurable: true },
  })
const state = () => screen.getByRole('status').textContent

function open(active?: boolean) {
  const view = render(<Page active={active} />)
  size('page', window.innerHeight - 48, 3000)
  size('small', 100, 3000)
  size('in-dialog', window.innerHeight - 48, 3000)
  return view
}

beforeEach(() => {
  pathname = '/a'
})

describe('the button on a phone', () => {
  it('steps aside while the page is read downwards, and is back on the way up', () => {
    open()
    expect(state()).toBe('there')
    scroll('page', 60)
    expect(state()).toBe('aside')
    scroll('page', 57) // a finger trembles
    expect(state()).toBe('aside')
    scroll('page', 30)
    expect(state()).toBe('there')
  })

  it('is back at the end, which keeps room for it, and at the top', () => {
    open()
    scroll('page', 500)
    scroll('page', 3000 - (window.innerHeight - 48))
    expect(state()).toBe('there')
    scroll('page', 500)
    scroll('page', 600)
    expect(state()).toBe('aside')
    scroll('page', 0)
    expect(state()).toBe('there')
  })

  it('is there on the next page', () => {
    const view = open()
    scroll('page', 60)
    pathname = '/b'
    view.rerender(<Page />)
    expect(state()).toBe('there')
  })

  it('minds the page only, and never moves on a wide screen', () => {
    const view = open()
    scroll('small', 500)
    scroll('in-dialog', 500)
    expect(state()).toBe('there')
    view.unmount()
    open(false)
    scroll('page', 500)
    expect(state()).toBe('there')
  })
})
