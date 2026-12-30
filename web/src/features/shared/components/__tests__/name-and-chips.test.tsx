import { describe, expect, it } from 'vitest'
import { render } from '@testing-library/react'

import { NameAndChips } from '../name-and-chips'

const classes = (el: Element | null) => (el?.className ?? '').split(/\s+/)

describe('NameAndChips', () => {
  it('wraps the chips under a name that does not fit beside them', () => {
    const { container } = render(
      <NameAndChips
        name={<span className="truncate">A very long program name</span>}
        chips={<span>accept the terms to open</span>}
      />
    )
    const frame = container.querySelector('[data-slot="name-and-chips"]')
    const name = container.querySelector('[data-slot="name-and-chips-name"]')
    const chips = container.querySelector('[data-slot="name-and-chips-chips"]')
    // The frame wraps: the chips move to their own line instead of squeezing the name.
    expect(classes(frame)).toContain('flex')
    // Important, so a phone card's title (`[&_.flex]:flex-nowrap`) cannot undo it.
    expect(classes(frame)).toContain('flex-wrap!')
    // The name asks for its whole width first (basis auto) and may still end in its ellipsis.
    expect(classes(name)).toContain('flex-[1_1_auto]')
    expect(classes(name)).toContain('min-w-0')
    expect(classes(name)).not.toContain('flex-1')
    // The chips never shrink.
    expect(classes(chips)).toContain('shrink-0')
    // On their own line they wrap inside the frame instead of running past it.
    expect(classes(chips)).toContain('max-w-full')
    expect(name?.nextElementSibling).toBe(chips)
  })

  it('draws no chips box when there are none', () => {
    for (const chips of [undefined, null, false, ''] as const) {
      const { container, unmount } = render(<NameAndChips name="Name" chips={chips} />)
      expect(container.querySelector('[data-slot="name-and-chips-chips"]')).toBeNull()
      unmount()
    }
  })

  it('holds the chips at the row end on request and takes the caller slots', () => {
    const { container } = render(
      <NameAndChips
        slot="queue-card-head"
        nameSlot="queue-card-title"
        chipsSlot="queue-card-state"
        align="start"
        chipsAtEnd
        name="Name"
        chips="Pending"
      />
    )
    expect(classes(container.querySelector('[data-slot="queue-card-head"]'))).toContain(
      'items-start'
    )
    expect(container.querySelector('[data-slot="queue-card-title"]')?.textContent).toBe('Name')
    expect(classes(container.querySelector('[data-slot="queue-card-state"]'))).toContain('ms-auto')
  })
})
