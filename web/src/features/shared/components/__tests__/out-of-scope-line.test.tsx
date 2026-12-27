import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { OutOfScopeLine } from '../out-of-scope-line'

describe('OutOfScopeLine', () => {
  it('is absent when nothing is left out', () => {
    const { container } = render(<OutOfScopeLine open={0} critical={0} />)
    expect(container).toBeEmptyDOMElement()
  })

  it('says how many are left out and links to them', () => {
    render(<OutOfScopeLine open={1200} critical={3} />)
    const link = screen.getByRole('link', {
      name: 'Out of scope: 1,200 open findings (3 critical)',
    })
    expect(link).toHaveAttribute(
      'href',
      '/findings?informational=true&out_of_scope=only&state=open'
    )
  })
})
