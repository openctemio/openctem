/** ActivePill: the one on/off state of a configured thing, as the shared state pill. */
import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { ActivePill } from '../active-pill'

describe('ActivePill', () => {
  it('reads Active as the ok state and Inactive as the off state, with text', () => {
    const { rerender } = render(<ActivePill active />)
    const on = screen.getByText('Active').closest('[data-slot="health-status"]')
    expect(on).toHaveAttribute('data-health', 'ok')
    expect(on).toHaveAttribute('data-state', 'active')
    rerender(<ActivePill active={false} />)
    const off = screen.getByText('Inactive').closest('[data-slot="health-status"]')
    expect(off).toHaveAttribute('data-health', 'off')
  })

  it('takes the page own words', () => {
    render(<ActivePill active={false} inactiveLabel="Disabled" />)
    expect(screen.getByText('Disabled')).toBeInTheDocument()
  })

  it('never carries a colour class of its own on the text', () => {
    render(<ActivePill active />)
    const pill = screen.getByText('Active').closest('[data-slot="health-status"]')
    expect(pill?.className).not.toMatch(/\b(bg|border)-success/)
  })
})
