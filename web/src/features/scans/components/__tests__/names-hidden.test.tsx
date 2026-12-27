import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'

import { NamesHidden } from '../names-hidden'

describe('NamesHidden', () => {
  it('says how many names are outside the access of the reader', () => {
    render(<NamesHidden count={3} text />)
    const note = screen.getByRole('note')
    expect(note).toHaveTextContent('3 more targets outside your access')
    expect(note).toHaveTextContent('Error texts are left out')
  })

  it('counts one name in the singular', () => {
    render(<NamesHidden count={1} />)
    expect(screen.getByRole('note')).toHaveTextContent(/^1 more target outside your access$/)
  })

  it('says that a condition of the rule is left out, wherever it stands', () => {
    const hidden = { any: [{ not: { field: 'name', op: 'in', value_hidden: true } }] }
    const { rerender } = render(<NamesHidden rule={{ v: 1, filter: hidden }} />)
    const line = /^The selection has a condition outside your access\.$/
    expect(screen.getByRole('note')).toHaveTextContent(line)
    rerender(<NamesHidden rule={[undefined, [{ field: 'asset_selection', after: hidden }]]} />)
    expect(screen.getByRole('note')).toHaveTextContent(line)
    rerender(<NamesHidden rule={{ filter: { field: 'tag', op: 'in', value: ['env:prod'] } }} />)
    expect(screen.queryByRole('note')).not.toBeInTheDocument()
  })

  it('shows nothing to a reader who sees everything', () => {
    const { container } = render(<NamesHidden />)
    expect(container).toBeEmptyDOMElement()
  })
})
