/**
 * A desktop tab strip that hides tabs past an edge: the icons go first, then
 * the frame's scroll buttons show at the cut edges (on a fine pointer, by the
 * strip's fade marks). The buttons are pointer conveniences: hidden from
 * assistive technology and out of the tab order.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render } from '@testing-library/react'
import { Tabs, TabsList, TabsTrigger } from '../tabs'

const proto = HTMLElement.prototype
// jsdom draws nothing and has no scrollBy; the strip reveals its active tab with it.
proto.scrollBy ??= () => {}
const saved = {
  client: Object.getOwnPropertyDescriptor(proto, 'clientWidth'),
  scroll: Object.getOwnPropertyDescriptor(proto, 'scrollWidth'),
}

function layout(client: number, scroll: number) {
  Object.defineProperty(proto, 'clientWidth', { configurable: true, get: () => client })
  Object.defineProperty(proto, 'scrollWidth', { configurable: true, get: () => scroll })
}

afterEach(() => {
  if (saved.client) Object.defineProperty(proto, 'clientWidth', saved.client)
  if (saved.scroll) Object.defineProperty(proto, 'scrollWidth', saved.scroll)
})

function strip() {
  return render(
    <Tabs defaultValue="a">
      <TabsList>
        {['a', 'b', 'c'].map((v) => (
          <TabsTrigger key={v} value={v}>
            <svg aria-hidden />
            Tab {v}
          </TabsTrigger>
        ))}
      </TabsList>
    </Tabs>
  )
}

describe('tab strip on a desktop', () => {
  it('sits in a frame with a scroll button per edge, hidden from assistive technology', () => {
    const { container } = strip()
    const frame = container.querySelector('[data-slot="tab-strip-frame"]')
    expect(frame).not.toBeNull()
    expect(frame?.firstElementChild).toHaveAttribute('data-slot', 'tabs-list')
    for (const side of ['start', 'end']) {
      const b = frame?.querySelector(`[data-strip-scroll="${side}"]`)
      expect(b).toHaveAttribute('aria-hidden', 'true')
      expect(b).toHaveAttribute('tabindex', '-1')
      // Shown only on a fine pointer, by the strip's fade mark of that edge.
      expect(b?.className).toContain(`pointer-fine:peer-data-[fade-${side}=true]/strip:flex`)
      // Beside the strip in the frame's row, never laid over it: a shown
      // button narrows the strip instead of covering its last tab.
      expect(b?.className).not.toMatch(/\babsolute\b/)
      // A square 32px icon button centred in the 40px row: stretched to the
      // row's height it would be 32 by 40.
      expect(b).toHaveClass('size-8', 'self-center')
    }
    expect(frame).toHaveClass('flex')
  })

  it('takes input on the strip itself for the user’s, bubbling or not', () => {
    layout(300, 500)
    const { container } = strip()
    const list = container.querySelector<HTMLElement>('[data-slot="tabs-list"]')!
    // The current tab is out of view: a scroll nobody made brings it back.
    const tab = list.querySelector<HTMLElement>('[data-state="active"]')!
    tab.getBoundingClientRect = () => new DOMRect(-200, 0, 60, 40)
    const scrollBy = vi.spyOn(list, 'scrollBy').mockImplementation(() => {})
    fireEvent.scroll(list)
    expect(scrollBy).toHaveBeenCalled()
    scrollBy.mockClear()
    // A swipe: the frame hears it even from an event that does not bubble.
    list.dispatchEvent(new Event('touchstart'))
    fireEvent.scroll(list)
    expect(scrollBy).not.toHaveBeenCalled()
  })

  it('leaves a swiped row alone when its own scroll button narrows it', () => {
    let resized = () => {}
    vi.stubGlobal(
      'ResizeObserver',
      class {
        constructor(callback: () => void) {
          resized = callback
        }
        observe() {}
        disconnect() {}
      }
    )
    let frameWidth = 300
    let buttons = 0
    Object.defineProperty(proto, 'clientWidth', {
      configurable: true,
      get(this: HTMLElement) {
        return this.dataset.slot === 'tabs-list' ? frameWidth - buttons : frameWidth
      },
    })
    Object.defineProperty(proto, 'scrollWidth', { configurable: true, get: () => 500 })
    const { container } = strip()
    const list = container.querySelector<HTMLElement>('[data-slot="tabs-list"]')!
    const tab = list.querySelector<HTMLElement>('[data-state="active"]')!
    tab.getBoundingClientRect = () => new DOMRect(-200, 0, 60, 40)
    const scrollBy = vi.spyOn(list, 'scrollBy').mockImplementation(() => {})
    list.dispatchEvent(new Event('touchstart'))
    fireEvent.scroll(list)
    // The swipe cut the start edge: its button shows and takes 32px.
    buttons = 32
    resized()
    expect(scrollBy).not.toHaveBeenCalled()
    // The row itself changing size (a turned phone) still brings the tab back.
    frameWidth = 260
    resized()
    expect(scrollBy).toHaveBeenCalled()
    vi.unstubAllGlobals()
  })

  it('drops the icons while the tabs do not fit with them', () => {
    layout(300, 500)
    const { container } = strip()
    expect(container.querySelector('[data-slot="tabs-list"]')).toHaveAttribute(
      'data-icons',
      'false'
    )
  })

  it('keeps the icons when the tabs fit', () => {
    layout(500, 500)
    const { container } = strip()
    expect(container.querySelector('[data-slot="tabs-list"]')).not.toHaveAttribute('data-icons')
  })
})
