import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import { RegisterCapNote } from '../register-cap-note'

describe('RegisterCapNote', () => {
  it('says where a cut list stops', () => {
    render(<RegisterCapNote pages={{ data: [1, 2], total: 5 }} />)
    expect(screen.getByText('The list stops at 2 of 5.')).toBeInTheDocument()
  })

  it('says nothing about a complete list', () => {
    const { container } = render(<RegisterCapNote pages={{ data: [1, 2], total: 2 }} />)
    expect(container).toBeEmptyDOMElement()
  })
})
