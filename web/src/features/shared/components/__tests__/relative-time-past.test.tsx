/**
 * A time something already happened (computed, created, last seen) never
 * reads as future: a server clock that ran ahead stamped the dashboard
 * snapshot hours ahead and the header read "Updated in 3h".
 */
import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { RelativeTime } from '../relative-time'

const ahead = () => new Date(Date.now() + 2 * 3_600_000 + 17 * 60_000)

describe('RelativeTime past', () => {
  it('reads a future stamp as just now', () => {
    render(<RelativeTime date={ahead()} past />)
    const el = screen.getByText('just now')
    expect(el.tagName).toBe('TIME')
  })

  it('still reads a past stamp as its age', () => {
    render(<RelativeTime date={new Date(Date.now() - 3 * 3_600_000)} past />)
    expect(screen.getByText(/3 hours ago/)).toBeInTheDocument()
  })

  it('keeps future times for dates that may lie ahead (expiry, next run)', () => {
    render(<RelativeTime date={ahead()} />)
    expect(screen.getByText(/^in /)).toBeInTheDocument()
  })
})
