import { describe, it, expect, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import type { FindingDetail } from '../../../types'
import type { FindingTriage } from '../../../hooks/use-finding-triage'

const setActivity = vi.fn()
vi.mock('@/hooks/use-url-param', () => ({ useUrlFilter: () => ['', setActivity] }))
vi.mock('@/lib/permissions', () => ({ useCanMutate: () => false }))
vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({
    t: (_k: string, fallback?: string, vars?: Record<string, string | number>) =>
      (fallback ?? _k).replace(/\{(\w+)\}/g, (_m, k) => String(vars?.[k] ?? '')),
    locale: 'en',
  }),
}))
vi.mock('@/components/link', () => ({
  default: ({ children, ...p }: { children: React.ReactNode }) => <a {...p}>{children}</a>,
}))
// Neighbouring pieces have their own tests.
vi.mock('../../status-select', () => ({ StatusSelect: () => null }))
vi.mock('../../severity-select', () => ({ SeveritySelect: () => null }))
vi.mock('../../assignee-select', () => ({ AssigneeSelect: () => null }))
vi.mock('../../priority-class-badge', () => ({ PriorityClassBadge: () => null }))
vi.mock('../finding-people', () => ({ FindingPeople: () => null }))
vi.mock('../finding-ticket-links', () => ({ FindingTicketLinks: () => null }))
vi.mock('../severity-provenance', () => ({ SeverityProvenance: () => null }))
vi.mock('../sla-why-this-date', () => ({ SlaWhyThisDate: () => null }))

const { FindingProperties } = await import('../finding-properties')

const hoursAgo = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString()

function view(over: Partial<FindingDetail> = {}) {
  const finding = {
    id: 'f1',
    title: 'Open port',
    severity: 'medium',
    status: 'new',
    source: 'dast',
    assets: [],
    evidence: [],
    remediation: { description: '', steps: [], references: [], progress: 0 },
    relatedFindings: [],
    discoveredAt: '2026-05-07T00:00:00Z',
    createdAt: '2026-05-07T00:00:00Z',
    updatedAt: hoursAgo(1),
    activities: [],
    ...over,
  } as unknown as FindingDetail
  return render(
    <FindingProperties finding={finding} triage={{ status: 'new' } as unknown as FindingTriage} />
  )
}

const row = (c: HTMLElement) => c.querySelector('[data-slot="last-change"]') as HTMLElement

describe('FindingProperties last change', () => {
  it('says when, who and what, and opens the history', () => {
    const { container } = view({
      lastChange: {
        at: hoursAgo(2),
        what: 'status_changed',
        from: 'new',
        to: 'confirmed',
        by: { kind: 'person', name: 'Sam Rivera' },
      },
    })
    expect(screen.getByText('Last change')).toBeInTheDocument()
    expect(row(container)).toHaveTextContent('2 hours ago')
    expect(row(container)).toHaveTextContent('Sam Rivera')
    expect(row(container)).toHaveTextContent('changed status New → Confirmed')
    fireEvent.click(screen.getByRole('button', { name: /2 hours ago/ }))
    expect(setActivity).toHaveBeenCalledWith('open')
  })

  it('says the history has none, and never shows the record write instead', () => {
    const { container } = view()
    expect(screen.getByText('Not in the history')).toBeInTheDocument()
    expect(container.textContent).not.toContain('1 hour ago')
  })

  it('leaves the row out for a campaign finding', () => {
    view({ source: 'pentest' })
    expect(screen.queryByText('Last change')).toBeNull()
  })

  it('shows last seen also on the day it was first seen', () => {
    const now = hoursAgo(3)
    view({ discoveredAt: now, lastSeenAt: now })
    expect(screen.getByText('Last seen')).toBeInTheDocument()
  })

  it('cleans the name of an application it does not know', () => {
    const { container } = view({
      lastChange: {
        at: hoursAgo(2),
        what: 'comment_added',
        by: {
          kind: 'person',
          name: 'Sam Rivera',
          via: { kind: 'connected', name: 'Helper\u202Eevil\u0000' },
        },
      },
    })
    expect(row(container).textContent).toContain('Helper')
    expect(row(container).textContent).not.toMatch(/[\u202E\u0000]/)
  })
})
