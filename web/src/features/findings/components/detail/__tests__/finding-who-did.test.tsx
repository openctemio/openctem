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

  const person = (name: string, id = 'u1') => ({ kind: 'person' as const, id, name })

  it('shows fix reported, retest and approval, each with who and when', () => {
    render(
      <FindingWhoDid
        steps={{
          fix_reported: { by: person('Tran Binh'), at: '2026-01-15T12:00:00Z' },
          retest: {
            requested_by: person('Nguyen Lan', 'u2'),
            pending: false,
            outcome: 'confirmed_fixed',
            at: '2026-01-16T12:00:00Z',
          },
          approval: {
            approved_by: person('Pham Minh', 'u3'),
            requested_by: person('Tran Binh'),
            at: '2026-01-17T12:00:00Z',
          },
        }}
      />
    )
    expect(screen.getAllByRole('term').map((e) => e.textContent)).toEqual([
      'Fix reported',
      'Retest',
      'Approval',
    ])
    expect(screen.getByText('Nguyen Lan asked')).toBeInTheDocument()
    expect(screen.getByText('Passed, Jan 16, 2026')).toBeInTheDocument()
    expect(screen.getByText('Pham Minh')).toBeInTheDocument()
    expect(screen.getByText('Tran Binh asked')).toBeInTheDocument()
  })

  it('reads a waiting retest the platform asked for as automatic', () => {
    render(
      <FindingWhoDid
        steps={{
          retest: {
            requested_by: { kind: 'automatic' },
            pending: true,
            at: '2026-01-16T12:00:00Z',
          },
        }}
      />
    )
    expect(screen.getByText('Automatic')).toBeInTheDocument()
    expect(screen.getByText('Waiting, Jan 16, 2026')).toBeInTheDocument()
  })

  it('names a tracker account, a former member, and nobody it does not know', () => {
    render(
      <FindingWhoDid
        steps={{
          fix_reported: {
            by: { kind: 'tracker', tool: 'github', account: 'binh-tran' },
            at: '2026-01-15T12:00:00Z',
          },
          approval: {
            approved_by: { kind: 'former_member' },
            requested_by: { kind: 'tracker', tool: 'jira' },
            at: '2026-01-17T12:00:00Z',
          },
        }}
      />
    )
    expect(screen.getByText('binh-tran in GitHub')).toBeInTheDocument()
    expect(screen.getByText('Former member')).toBeInTheDocument()
    expect(screen.getByText('Changed in Jira')).toBeInTheDocument()
  })

  it('marks the AI that asked, with its person', () => {
    render(
      <FindingWhoDid
        steps={{
          retest: {
            requested_by: { ...person('Nguyen Lan'), via: { kind: 'ai_agent', name: 'Claude' } },
            pending: true,
            at: '2026-01-16T12:00:00Z',
          },
        }}
      />
    )
    expect(screen.getByTestId('via-line')).toHaveTextContent('Nguyen Lan, via Claude')
    expect(screen.getByTestId('ai-badge')).toBeInTheDocument()
  })

  it('folds the earlier steps on a phone until asked', () => {
    render(
      <FindingWhoDid
        triage={{ id: 'u8', name: 'Ha Le', at: '2026-01-14T12:00:00Z' }}
        steps={{ fix_reported: { by: person('Tran Binh'), at: '2026-01-15T12:00:00Z' } }}
      />
    )
    const row = (label: string) =>
      screen.getByText(label, { selector: 'dt' }).closest('[data-slot="property-row"]')
    expect(row('Triage')).toHaveClass('max-md:hidden')
    expect(row('Fix reported')).not.toHaveClass('max-md:hidden')
    fireEvent.click(screen.getByRole('button', { name: 'All steps' }))
    expect(row('Triage')).not.toHaveClass('max-md:hidden')
  })

  it('keeps the lines of a value on one edge: a name is a block that follows the alignment', () => {
    render(<FindingWhoDid triage={{ id: 'u8', name: 'Ha Le', decision: 'confirmed' }} />)
    const name = screen.getByText('Ha Le')
    // A flex box keeps its content at the start of a right-aligned value.
    expect(name.closest('.flex')?.closest('dd') ?? null).toBeNull()
  })

  it('leaves room under the history link, as under every group', () => {
    const { container } = render(<FindingWhoDid historyLink triage={{ id: 'u8', name: 'Ha Le' }} />)
    expect(container.querySelector('[data-slot="finding-who-did"]')).toHaveClass('md:pb-3')
  })

  it('has no fold for a single step', () => {
    render(<FindingWhoDid triage={{ id: 'u8', name: 'Ha Le' }} />)
    expect(screen.queryByRole('button', { name: 'All steps' })).toBeNull()
  })
})
