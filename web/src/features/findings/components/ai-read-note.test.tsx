import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import type { ApiApproval } from '../types'
import { AIReadNote } from './ai-read-note'

describe('AIReadNote', () => {
  it.each<[ApiApproval['ai_read'], string]>([
    ['read', 'AI read the evidence'],
    ['none_stored', 'No evidence is stored'],
    ['not_available', 'AI was not allowed to see the evidence'],
    ['unknown', 'Not known whether AI read the evidence'],
  ])('says what %s means', (value, text) => {
    render(<AIReadNote approval={{ ai_read: value }} />)
    expect(screen.getByTestId('approval-ai-read')).toHaveTextContent(text)
    expect(screen.queryByText(/gives orders to AI/)).toBeNull()
  })

  it('warns about text that gives orders to AI', () => {
    render(<AIReadNote approval={{ ai_read: 'read_suspicious' }} />)
    expect(screen.getByText('AI read the evidence')).toBeInTheDocument()
    expect(screen.getByText(/gives orders to AI/)).toBeInTheDocument()
  })

  it('shows nothing on a request without it', () => {
    const { container } = render(<AIReadNote approval={{}} />)
    expect(container).toBeEmptyDOMElement()
  })
})
