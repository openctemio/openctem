import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { FindingExceptionBand } from '../finding-exception-band'

describe('FindingExceptionBand', () => {
  it('says which approval is missing, and names the exception when the API does', () => {
    const { rerender } = render(
      <FindingExceptionBand finding={{ approvalShort: { has: 'single', needs: 'peer' } }} />
    )
    expect(screen.getByText('Its exception needs another approval')).toBeVisible()
    expect(screen.getByText(/It has: One person\. This finding needs: Peer review\./)).toBeVisible()
    expect(screen.queryByRole('link')).toBeNull()
    rerender(
      <FindingExceptionBand
        finding={{ approvalShort: { ruleName: 'Vendored code', has: 'single', needs: 'peer' } }}
      />
    )
    expect(screen.getByRole('link', { name: 'Vendored code' })).toHaveAttribute(
      'href',
      '/exceptions'
    )
  })

  it('says nothing otherwise', () => {
    const { container } = render(<FindingExceptionBand finding={{}} />)
    expect(container).toBeEmptyDOMElement()
  })
})
