/**
 * A strip that scrolls sideways fades its edges over 2.5rem (40 px) where more
 * tabs are hidden. The active tab is scrolled into full view, also when it is
 * inside the strip's box but under that fade.
 */
import * as React from 'react'
import { describe, it, expect, vi, afterEach } from 'vitest'
import { render } from '@testing-library/react'
import { useTabStripScroll } from '../tabs'

type Box = { left: number; right: number }

function rect({ left, right }: Box): DOMRect {
  const width = right - left
  return { left, right, width, top: 0, bottom: 40, height: 40, x: left, y: 0, toJSON: () => ({}) }
}

/** A 358 px strip with 600 px of tabs, scrolled to `scrollLeft`; the active tab sits at `active`. */
function Strip({
  scrollLeft,
  active,
  onScrollBy,
}: {
  scrollLeft: number
  active: Box
  onScrollBy: (l: number) => void
}) {
  const ref = React.useRef<HTMLDivElement | null>(null)
  const setRef = (el: HTMLDivElement | null) => {
    if (el && !ref.current) {
      Object.defineProperty(el, 'scrollWidth', { value: 600, configurable: true })
      Object.defineProperty(el, 'clientWidth', { value: 358, configurable: true })
      Object.defineProperty(el, 'scrollLeft', { value: scrollLeft, configurable: true })
      el.getBoundingClientRect = () => rect({ left: 0, right: 358 })
      el.scrollBy = ((o: ScrollToOptions) => onScrollBy(o.left ?? 0)) as typeof el.scrollBy
      const tab = el.querySelector<HTMLElement>('[data-state="active"]')
      if (tab) tab.getBoundingClientRect = () => rect(active)
    }
    ref.current = el
  }
  useTabStripScroll(ref)
  return (
    <div ref={setRef}>
      <button data-state="inactive">Overview</button>
      <button data-state="active">Activity</button>
    </div>
  )
}

afterEach(() => vi.restoreAllMocks())

describe('useTabStripScroll reveals the active tab', () => {
  it('scrolls a tab that sits under the end fade (inside the box, half hidden)', () => {
    const onScrollBy = vi.fn()
    render(<Strip scrollLeft={0} active={{ left: 290, right: 350 }} onScrollBy={onScrollBy} />)
    expect(onScrollBy).toHaveBeenCalled()
    expect(onScrollBy.mock.calls[0][0]).toBeGreaterThan(0)
  })

  it('scrolls a tab that sits under the start fade', () => {
    const onScrollBy = vi.fn()
    render(<Strip scrollLeft={120} active={{ left: 8, right: 70 }} onScrollBy={onScrollBy} />)
    expect(onScrollBy).toHaveBeenCalled()
    expect(onScrollBy.mock.calls[0][0]).toBeLessThan(0)
  })

  it('leaves a tab alone when it is clear of both fades', () => {
    const onScrollBy = vi.fn()
    render(<Strip scrollLeft={120} active={{ left: 120, right: 200 }} onScrollBy={onScrollBy} />)
    expect(onScrollBy).not.toHaveBeenCalled()
  })

  it('leaves the last tab alone at the end of the strip, where the end fade is off', () => {
    const onScrollBy = vi.fn()
    render(<Strip scrollLeft={242} active={{ left: 290, right: 356 }} onScrollBy={onScrollBy} />)
    expect(onScrollBy).not.toHaveBeenCalled()
  })
})

describe('useTabStripScroll after the strip was mounted hidden', () => {
  it('reveals the active tab once the strip gets its width (SettleGroup releases it)', () => {
    let fire: () => void = () => {}
    class FakeResizeObserver {
      constructor(cb: () => void) {
        fire = cb
      }
      observe() {}
      disconnect() {}
      unobserve() {}
    }
    vi.stubGlobal('ResizeObserver', FakeResizeObserver)
    const onScrollBy = vi.fn()
    let el: HTMLDivElement | null = null
    let shown = false
    function HiddenStrip() {
      const ref = React.useRef<HTMLDivElement | null>(null)
      const setRef = (node: HTMLDivElement | null) => {
        if (node && !ref.current) {
          el = node
          Object.defineProperty(node, 'scrollWidth', {
            get: () => (shown ? 600 : 0),
            configurable: true,
          })
          Object.defineProperty(node, 'clientWidth', {
            get: () => (shown ? 358 : 0),
            configurable: true,
          })
          Object.defineProperty(node, 'scrollLeft', { value: 0, configurable: true })
          node.getBoundingClientRect = () =>
            rect(shown ? { left: 0, right: 358 } : { left: 0, right: 0 })
          node.scrollBy = ((o: ScrollToOptions) => onScrollBy(o.left ?? 0)) as typeof node.scrollBy
          const tab = node.querySelector<HTMLElement>('[data-state="active"]')
          if (tab)
            tab.getBoundingClientRect = () =>
              rect(shown ? { left: 500, right: 580 } : { left: 0, right: 0 })
        }
        ref.current = node
      }
      useTabStripScroll(ref)
      return (
        <div ref={setRef}>
          <button data-state="inactive">Overview</button>
          <button data-state="active">Activity</button>
        </div>
      )
    }
    render(<HiddenStrip />)
    expect(el).not.toBeNull()
    // Hidden: 0 px wide, nothing to scroll yet.
    expect(onScrollBy).not.toHaveBeenCalled()
    shown = true
    fire()
    expect(onScrollBy).toHaveBeenCalled()
    expect(onScrollBy.mock.calls[0][0]).toBeGreaterThan(0)
    vi.unstubAllGlobals()
  })
})

/** A strip whose scroll position a test moves, as the browser would. */
function MovableStrip({ onScrollBy }: { onScrollBy: (l: number) => void }) {
  const ref = React.useRef<HTMLDivElement | null>(null)
  const setRef = (el: HTMLDivElement | null) => {
    if (el && !ref.current) {
      let x = 0
      Object.defineProperty(el, 'scrollWidth', { value: 544, configurable: true })
      Object.defineProperty(el, 'clientWidth', { value: 348, configurable: true })
      Object.defineProperty(el, 'scrollLeft', {
        get: () => x,
        set: (v: number) => {
          x = v
        },
        configurable: true,
      })
      el.getBoundingClientRect = () => rect({ left: 0, right: 348 })
      el.scrollBy = ((o: ScrollToOptions) => onScrollBy(o.left ?? 0)) as typeof el.scrollBy
      // The first tab is the active one: in view at 0, hidden once scrolled.
      const tab = el.querySelector<HTMLElement>('[data-state="active"]')
      if (tab) tab.getBoundingClientRect = () => rect({ left: -x, right: 66 - x })
    }
    ref.current = el
  }
  useTabStripScroll(ref)
  return (
    <div ref={setRef} data-testid="strip">
      <button data-state="active">Repositories</button>
      <button data-state="inactive">Pull request feedback</button>
    </div>
  )
}

describe('useTabStripScroll after a scroll the user did not make', () => {
  it('brings the active tab back when the browser scrolls the strip to its end', () => {
    const onScrollBy = vi.fn()
    const { getByTestId } = render(<MovableStrip onScrollBy={onScrollBy} />)
    expect(onScrollBy).not.toHaveBeenCalled()
    const strip = getByTestId('strip')
    strip.scrollLeft = 196
    strip.dispatchEvent(new Event('scroll'))
    expect(onScrollBy).toHaveBeenCalled()
    expect(onScrollBy.mock.calls[0][0]).toBeLessThan(0)
  })

  it('leaves the strip where the user swiped it', () => {
    const onScrollBy = vi.fn()
    const { getByTestId } = render(<MovableStrip onScrollBy={onScrollBy} />)
    const strip = getByTestId('strip')
    strip.dispatchEvent(new Event('touchstart'))
    strip.scrollLeft = 196
    strip.dispatchEvent(new Event('scroll'))
    expect(onScrollBy).not.toHaveBeenCalled()
    expect(strip.dataset.fadeStart).toBe('true')
  })

  it('still stands there 3 s after the finger lifted, for the tap that follows', () => {
    vi.useFakeTimers()
    const measured: (() => void)[] = []
    vi.stubGlobal(
      'ResizeObserver',
      class {
        constructor(cb: () => void) {
          measured.push(cb)
        }
        observe() {}
        disconnect() {}
        unobserve() {}
      }
    )
    try {
      const onScrollBy = vi.fn()
      const { getByTestId } = render(<MovableStrip onScrollBy={onScrollBy} />)
      const strip = getByTestId('strip')
      strip.dispatchEvent(new Event('touchstart'))
      // The finger, then the momentum: it goes on after the first 1.5 s.
      for (let x = 20; x <= 200; x += 20) {
        strip.scrollLeft = Math.min(x, 196)
        strip.dispatchEvent(new Event('scroll'))
        vi.advanceTimersByTime(200)
      }
      vi.advanceTimersByTime(3000)
      // A count that arrives now measures the strip again.
      measured.forEach((cb) => cb())
      strip.dispatchEvent(new Event('touchstart'))
      expect(onScrollBy).not.toHaveBeenCalled()
      expect(strip.scrollLeft).toBe(196)
    } finally {
      vi.unstubAllGlobals()
      vi.useRealTimers()
    }
  })
})

/**
 * A page opened on its last tab: the counts of the tabs before it arrive later
 * and push it to the right, while the strip keeps its own width.
 */
function openOnLastTab() {
  const resized: (() => void)[] = []
  class FakeResizeObserver {
    constructor(cb: () => void) {
      resized.push(cb)
    }
    observe() {}
    disconnect() {}
    unobserve() {}
  }
  vi.stubGlobal('ResizeObserver', FakeResizeObserver)
  // The strip shows 350 px. Before the counts: 350 px of tabs, the last at 290.
  let x = 0
  let grown = 0
  const strip = { el: null as HTMLElement | null }
  function OpenStrip() {
    const ref = React.useRef<HTMLDivElement | null>(null)
    const setRef = (el: HTMLDivElement | null) => {
      if (el && !ref.current) {
        strip.el = el
        Object.defineProperty(el, 'scrollWidth', { get: () => 350 + grown, configurable: true })
        Object.defineProperty(el, 'clientWidth', { value: 350, configurable: true })
        Object.defineProperty(el, 'scrollLeft', { get: () => x, configurable: true })
        el.getBoundingClientRect = () => rect({ left: 0, right: 350 })
        el.scrollBy = ((o: ScrollToOptions) => {
          x = Math.max(0, Math.min(grown, x + (o.left ?? 0)))
        }) as typeof el.scrollBy
        const tab = el.querySelector<HTMLElement>('[data-state="active"]')
        if (tab)
          tab.getBoundingClientRect = () => rect({ left: 290 + grown - x, right: 350 + grown - x })
      }
      ref.current = el
    }
    useTabStripScroll(ref)
    return (
      <div ref={setRef}>
        <button data-state="inactive">Findings</button>
        <button data-state="active">Settings</button>
      </div>
    )
  }
  render(<OpenStrip />)
  return {
    strip: () => strip.el as HTMLElement,
    left: () => x,
    /** The user swipes to `to`. */
    swipe: (to: number) => {
      strip.el?.dispatchEvent(new Event('touchstart'))
      x = to
      strip.el?.dispatchEvent(new Event('scroll'))
    },
    /** A count arrives: the tabs before the active one get wider. */
    grow: (px: number) => {
      grown += px
      for (const f of resized) f()
    },
  }
}

describe('useTabStripScroll while the counts arrive', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('keeps the tab the page opened on in full view', () => {
    const s = openOnLastTab()
    s.grow(30)
    expect(s.left()).toBe(30)
    s.grow(30)
    expect(s.left()).toBe(60)
  })

  it('leaves the strip where the user swiped it', () => {
    const s = openOnLastTab()
    s.grow(60)
    s.swipe(0)
    s.grow(30)
    expect(s.left()).toBe(0)
  })

  it('follows the open tab again once the user brought it back into view', () => {
    const s = openOnLastTab()
    s.grow(60)
    s.swipe(0)
    s.swipe(60)
    s.grow(30)
    expect(s.left()).toBe(90)
  })
})
