import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

import { HeldForCheckCount } from './held-for-check-count'

describe('HeldForCheckCount', () => {
  it('says how many findings are held and opens them', () => {
    const onShow = vi.fn()
    render(<HeldForCheckCount count={3} onShow={onShow} />)
    expect(screen.getByTestId('held-for-check-count')).toHaveTextContent(
      '3 findings are held for a check.'
    )
    fireEvent.click(screen.getByRole('button', { name: 'Show them' }))
    expect(onShow).toHaveBeenCalledOnce()
  })

  it('shows nothing when none is held', () => {
    const { container } = render(<HeldForCheckCount count={0} />)
    expect(container).toBeEmptyDOMElement()
  })
})
