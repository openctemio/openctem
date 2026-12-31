import { describe, it, expect, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import { FindingWhoDid } from '../finding-who-did'

const setActivity = vi.fn()
vi.mock('@/hooks/use-url-param', () => ({ useUrlFilter: () => ['', setActivity] }))
vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({
    t: (k: string, fallback?: string, vars?: Record<string, string | number>) =>
      (fallback ?? k).replace(/\{(\w+)\}/g, (_m, v) => String(vars?.[v] ?? '')),
    locale: 'en',
  }),
}))

describe('FindingWhoDid', () => {
  it('shows who triaged, the decision in words and the date', () => {
    render(
      <FindingWhoDid
        triage={{ id: 'u8', name: 'Ha Le', at: '2026-01-14T12:00:00Z', decision: 'confirmed' }}
      />
    )
    expect(screen.getByRole('group', { name: 'Who did what' })).toBeInTheDocument()
    expect(screen.getByText('Triage', { selector: 'dt' })).toBeInTheDocument()
    expect(screen.getByText('Ha Le')).toBeInTheDocument()
    expect(screen.getByText('Confirmed, Jan 14, 2026')).toBeInTheDocument()
  })

  it('always names the person with the AI that did it for them', () => {
    render(
      <FindingWhoDid
        triage={{
          id: 'u8',
          name: 'Nguyễn Lan',
          decision: 'false_positive',
          via: { kind: 'ai_agent', name: 'Claude' },
        }}
      />
    )
    expect(screen.getByTestId('via-line')).toHaveTextContent('Nguyễn Lan, via Claude')
    expect(screen.getByTestId('via-line').querySelector('[data-testid="ai-badge"]')).not.toBeNull()
  })

  it('reads a former member when the name is gone, never the id', () => {
    render(<FindingWhoDid triage={{ id: 'u-123', name: '', decision: 'accepted' }} />)
    expect(screen.getByText('Former member')).toBeInTheDocument()
    expect(document.body.textContent).not.toContain('u-123')
  })

  it('is absent when nothing happened', () => {
    const { container } = render(<FindingWhoDid />)
    expect(container).toBeEmptyDOMElement()
  })

  it('opens the history that already exists', () => {
    render(<FindingWhoDid historyLink triage={{ id: 'u8', name: 'Ha Le' }} />)
    fireEvent.click(screen.getByRole('button', { name: 'View history' }))
    expect(setActivity).toHaveBeenCalledWith('open')
  })
})
