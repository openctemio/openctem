/**
 * UX-371: the severity control never shows a bare number beside the level
 * ("Informational (9.3)" read as one value, and the 9.3 was the CVE's score,
 * not the finding's). It shows the finding's own score, named, or nothing.
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { SeveritySelect } from '../severity-select'

describe('SeveritySelect score', () => {
  it('shows no number for a finding with no score of its own', () => {
    render(<SeveritySelect value="info" onChange={vi.fn()} />)
    const button = screen.getByRole('button')
    expect(button).toHaveTextContent(/^Informational$/)
    expect(screen.queryByTestId('severity-cvss')).toBeNull()
  })

  it('names the score of the finding itself', () => {
    render(<SeveritySelect value="low" onChange={vi.fn()} cvss={8} />)
    expect(screen.getByTestId('severity-cvss')).toHaveTextContent('CVSS 8.0')
    expect(screen.getByRole('button')).not.toHaveTextContent('(8)')
  })

  it('treats a zero score as not scored', () => {
    render(<SeveritySelect value="high" onChange={vi.fn()} cvss={0} />)
    expect(screen.queryByTestId('severity-cvss')).toBeNull()
  })
})
