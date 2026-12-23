import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { FindingOutOfScopeBand } from '../finding-out-of-scope-band'

describe('FindingOutOfScopeBand', () => {
  it('says why a finding opened by its link is not in the lists', () => {
    render(<FindingOutOfScopeBand finding={{ assetOutOfScope: true }} />)
    expect(screen.getByText('Its asset is out of scope')).toBeVisible()
  })

  it('says nothing for an asset in scope', () => {
    const { container } = render(<FindingOutOfScopeBand finding={{ assetOutOfScope: false }} />)
    expect(container).toBeEmptyDOMElement()
  })
})
