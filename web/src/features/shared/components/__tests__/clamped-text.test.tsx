import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { ClampedText } from '../clamped-text'

describe('ClampedText', () => {
  it('shows a short text as it is, with no toggle', () => {
    render(<ClampedText>Short</ClampedText>)
    expect(screen.getByText('Short')).toBeInTheDocument()
    expect(screen.queryByRole('button')).toBeNull()
  })

  it('clamps a 4,000 character text and keeps all of it as the title', () => {
    const long = 'word '.repeat(800).trim()
    const { container } = render(<ClampedText lines={2}>{long}</ClampedText>)
    const line = container.querySelector('[dir="auto"]') as HTMLElement
    expect(line.className).toContain('line-clamp-2')
    expect(line.getAttribute('title')?.length).toBeGreaterThan(3000)
  })

  it('expands and collapses', () => {
    const long = 'word '.repeat(100).trim()
    const { container } = render(<ClampedText>{long}</ClampedText>)
    const button = screen.getByRole('button', { name: 'Show more' })
    expect(button).toHaveAttribute('aria-expanded', 'false')
    fireEvent.click(button)
    expect(screen.getByRole('button', { name: 'Show less' })).toHaveAttribute(
      'aria-expanded',
      'true'
    )
    expect((container.querySelector('[dir="auto"]') as HTMLElement).className).not.toContain(
      'line-clamp'
    )
  })

  it('renders nothing for an empty text', () => {
    const { container } = render(<ClampedText>{'  '}</ClampedText>)
    expect(container).toBeEmptyDOMElement()
  })
})
