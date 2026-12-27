import { useRef } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render } from '@testing-library/react'
import { cornerLift, useCornerBar, useCornerRoom } from '../corner-clearance'

const BUTTON = 48

/** A bar at a place on the screen, as a page pins one. */
function Bar({ left, right, top, bottom }: Record<'left' | 'right' | 'top' | 'bottom', number>) {
  const ref = useRef<HTMLDivElement>(null)
  useCornerBar(ref)
  return (
    <div
      ref={(el) => {
        ref.current = el
        if (el)
          el.getBoundingClientRect = () =>
            ({ left, right, top, bottom, height: bottom - top, width: right - left }) as DOMRect
      }}
    />
  )
}

describe('corner clearance', () => {
  beforeEach(() => {
    vi.stubGlobal('innerWidth', 1440)
    vi.stubGlobal('innerHeight', 900)
  })
  afterEach(() => vi.unstubAllGlobals())

  it('stays down without a bar, and beside one it does not touch', () => {
    expect(cornerLift(BUTTON)).toBe(0)
    render(<Bar left={470} right={970} top={820} bottom={876} />)
    expect(cornerLift(BUTTON)).toBe(0)
    expect(cornerLift(400)).toBe(0)
  })

  it('rises 8 px above a bar it would touch', () => {
    render(<Bar left={470} right={970} top={820} bottom={876} />)
    // The large window is wide enough to reach the bar: its lower edge ends at 812.
    expect(900 - 16 - cornerLift(720)).toBe(812)
  })

  it('rises above two bars that stand on each other', () => {
    render(
      <>
        <Bar left={256} right={1440} top={840} bottom={900} />
        <Bar left={256} right={1440} top={790} bottom={840} />
      </>
    )
    expect(900 - 16 - cornerLift(BUTTON)).toBe(782)
  })

  it('ignores a bar further up the page, and one that is gone', () => {
    render(<Bar left={256} right={1440} top={300} bottom={360} />)
    expect(cornerLift(BUTTON)).toBe(0)
    render(<Bar left={256} right={1440} top={840} bottom={900} />)
    expect(cornerLift(BUTTON)).toBeGreaterThan(0)
    cleanup()
    expect(cornerLift(BUTTON)).toBe(0)
  })

  it('moves toasts beside the window, or above its question box when there is no room', () => {
    const Room = ({ width }: { width: number }) => {
      useCornerRoom(width)
      return null
    }
    const css = (name: string) => document.documentElement.style.getPropertyValue(name)
    const view = render(<Room width={400} />)
    expect(css('--toast-corner-inset')).toBe('408px')
    expect(css('--toast-corner-lift')).toBe('0px')
    expect(css('--corner-space')).toBe('64px')
    vi.stubGlobal('innerWidth', 768)
    view.rerender(<Room width={720} />)
    expect(css('--toast-corner-inset')).toBe('0px')
    expect(css('--toast-corner-lift')).toBe('128px')
    view.unmount()
    expect(css('--corner-space')).toBe('')
    expect(css('--toast-corner-inset')).toBe('')
  })

  it('keeps room for the wider of two, and for the one that stays', () => {
    const Room = ({ width }: { width: number }) => {
      useCornerRoom(width)
      return null
    }
    const css = (name: string) => document.documentElement.style.getPropertyValue(name)
    // The window arrives before its button has made way, and leaves after it is back.
    const both = render(
      <>
        <Room width={400} />
        <Room width={48} />
      </>
    )
    expect(css('--toast-corner-inset')).toBe('408px')
    both.rerender(
      <>
        {null}
        <Room width={48} />
      </>
    )
    expect(css('--toast-corner-inset')).toBe('56px')
    expect(css('--corner-space')).toBe('64px')
  })
})
