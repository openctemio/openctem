import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { FindingHeldBand } from '../finding-held-band'

describe('FindingHeldBand', () => {
  it('says a held finding is held and why', () => {
    render(
      <FindingHeldBand
        finding={{ verificationState: 'held', holdReasons: ['refused_response'] }}
      />
    )
    expect(screen.getByText('Held for a check')).toBeInTheDocument()
    expect(screen.getByText(/Every stored answer refused the request/)).toBeInTheDocument()
  })

  it('shows nothing otherwise', () => {
    const { container } = render(<FindingHeldBand finding={{ verificationState: 'unchecked' }} />)
    expect(container).toBeEmptyDOMElement()
  })
})
