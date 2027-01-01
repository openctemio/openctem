import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import type { FindingDetail } from '../../../types'
import type { FindingTriage } from '../../../hooks/use-finding-triage'
import { showsProofOfFix } from '../../../lib/closure'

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
// Neighbouring pieces have their own tests; only the state rows matter here.
vi.mock('../../status-select', () => ({ StatusSelect: () => null }))
vi.mock('../../severity-select', () => ({ SeveritySelect: () => null }))
vi.mock('../../assignee-select', () => ({ AssigneeSelect: () => null }))
vi.mock('../../priority-class-badge', () => ({ PriorityClassBadge: () => null }))
vi.mock('../finding-people', () => ({ FindingPeople: () => null }))
vi.mock('../finding-ticket-links', () => ({ FindingTicketLinks: () => null }))
vi.mock('../severity-provenance', () => ({ SeverityProvenance: () => null }))
vi.mock('../sla-why-this-date', () => ({ SlaWhyThisDate: () => null }))

const { FindingProperties } = await import('../finding-properties')

const DUPLICATE_OF = '0b9c2f7e-3c1a-4c55-9f1e-0d6a1c2b3e4f'

function finding(over: Partial<FindingDetail> = {}): FindingDetail {
  return {
    id: 'f1',
    title: 'Open port',
    description: '',
    severity: 'medium',
    status: 'new',
    source: 'dast',
    assets: [],
    evidence: [],
    remediation: { description: '', steps: [], references: [], progress: 0 },
    relatedFindings: [],
    discoveredAt: '2026-05-07T00:00:00Z',
    createdAt: '2026-05-07T00:00:00Z',
    updatedAt: '2026-05-07T00:00:00Z',
    // A deadline that would read as a countdown on an open finding.
    slaDeadline: '2099-01-01T00:00:00Z',
    activities: [],
    ...over,
  } as unknown as FindingDetail
}

function renderState(status: string, over: Partial<FindingDetail> = {}) {
  return render(
    <FindingProperties
      finding={finding({ status: status as FindingDetail['status'], ...over })}
      triage={{ status } as unknown as FindingTriage}
    />
  )
}

/** The value of the property row with this label. */
function rowValue(label: string): HTMLElement {
  const term = screen.getByText(label, { selector: 'dt' })
  return term.closest('[data-slot="property-row"]')?.querySelector('dd') as HTMLElement
}

describe('FindingProperties state row by status', () => {
  it('an open finding shows its SLA countdown', () => {
    renderState('new')
    expect(screen.getByText('SLA due')).toBeInTheDocument()
    expect(screen.queryByText(/Marked false positive|Risk accepted|Resolved/)).toBeNull()
  })

  it('a false positive says so with its date, and has no SLA', () => {
    renderState('false_positive', { resolvedAt: '2026-11-02T10:00:00Z' })
    expect(screen.queryByText('SLA due')).toBeNull()
    expect(screen.queryByText('Resolved')).toBeNull()
    expect(screen.getByText('Marked false positive')).toBeInTheDocument()
    expect(rowValue('Marked false positive')).toHaveTextContent('Nov 2, 2026')
  })

  it('an accepted risk says until when, and when it was accepted', () => {
    renderState('accepted', {
      resolvedAt: '2026-11-02T10:00:00Z',
      acceptanceExpiresAt: '2027-02-01T00:00:00Z',
    })
    expect(screen.queryByText('SLA due')).toBeNull()
    expect(screen.queryByText('Resolved')).toBeNull()
    const value = rowValue('Risk accepted')
    expect(value).toHaveTextContent('Until Feb 1, 2027')
    expect(value).toHaveTextContent('On Nov 2, 2026')
  })

  it('an accepted risk without an end date says it has none', () => {
    renderState('accepted', { resolvedAt: '2026-11-02T10:00:00Z' })
    expect(rowValue('Risk accepted')).toHaveTextContent('No end date')
  })

  it('a duplicate links the finding it duplicates', () => {
    renderState('duplicate', { resolvedAt: '2026-11-02T10:00:00Z', duplicateOf: DUPLICATE_OF })
    expect(screen.queryByText('SLA due')).toBeNull()
    const link = screen.getByRole('link', { name: /The original finding/ })
    expect(link).toHaveAttribute('href', `/findings/${DUPLICATE_OF}`)
    expect(rowValue('Duplicate of')).toHaveTextContent('On Nov 2, 2026')
  })

  it('a resolved finding says Resolved with its date, once', () => {
    renderState('resolved', { resolvedAt: '2026-11-02T10:00:00Z', closureReason: 'fixed' })
    expect(screen.queryByText('SLA due')).toBeNull()
    expect(screen.getAllByText('Resolved')).toHaveLength(1)
    expect(rowValue('Resolved')).toHaveTextContent('Nov 2, 2026')
  })
})

describe('showsProofOfFix', () => {
  it('belongs to open work and to a resolve by a fix only', () => {
    expect(showsProofOfFix('new')).toBe(true)
    expect(showsProofOfFix('in_progress')).toBe(true)
    expect(showsProofOfFix('fix_applied')).toBe(true)
    expect(showsProofOfFix('resolved', 'fixed')).toBe(true)
    expect(showsProofOfFix('resolved', 'mitigated')).toBe(true)
    expect(showsProofOfFix('resolved')).toBe(true)
    expect(showsProofOfFix('resolved', 'obsolete_asset')).toBe(false)
    expect(showsProofOfFix('false_positive', 'detection_error')).toBe(false)
    expect(showsProofOfFix('accepted', 'risk_accepted')).toBe(false)
    expect(showsProofOfFix('duplicate', 'duplicate')).toBe(false)
  })
})

describe('FindingProperties: seen again since the decision', () => {
  it('says how often a finding marked not a real issue was seen again', () => {
    renderState('false_positive', {
      decisionSeenCount: 4,
      decisionLastSeenAt: '2026-05-08T00:00:00Z',
    } as Partial<FindingDetail>)
    expect(screen.getByTestId('decision-seen-again')).toHaveTextContent(
      'since it was marked not a real issue'
    )
    expect(screen.getByTestId('decision-seen-again')).toHaveTextContent('Last seen')
  })

  it('shows nothing when it was not seen again, or the finding is open', () => {
    renderState('false_positive', { decisionSeenCount: 0 } as Partial<FindingDetail>)
    expect(screen.queryByTestId('decision-seen-again')).not.toBeInTheDocument()
    renderState('confirmed', { decisionSeenCount: 3 } as Partial<FindingDetail>)
    expect(screen.queryByTestId('decision-seen-again')).not.toBeInTheDocument()
  })
})

describe('FindingProperties automatic closure reason', () => {
  const AUTO_RETEST = 'Automatic, because the retest passed'
  const AUTO_SCAN = 'Automatic, because a scan no longer found it'

  it('says the retest closed it', () => {
    renderState('resolved', { verification: 'retest', resolvedBy: 'u-1' })
    expect(screen.getByText(AUTO_RETEST)).toBeInTheDocument()
  })

  it('says a covering scan closed it when no person did', () => {
    renderState('resolved', { verification: 'covered_scan' })
    expect(screen.getByText(AUTO_SCAN)).toBeInTheDocument()
  })

  it('does not call a proposal a person approved automatic', () => {
    renderState('resolved', { verification: 'covered_scan', resolvedBy: 'u-1' })
    expect(screen.queryByText(AUTO_SCAN)).toBeNull()
  })

  it('an empty closer alone says nothing', () => {
    renderState('resolved', {})
    expect(screen.queryByText(/Automatic/)).toBeNull()
    expect(screen.queryByText('u-1')).toBeNull()
  })
})

describe('FindingProperties: who closed it', () => {
  const at = '2026-11-02T10:00:00Z'
  const binh = { kind: 'person' as const, id: 'u1', name: 'Tran Binh' }

  it('names who closed it under the date', () => {
    renderState('resolved', { resolvedAt: at, steps: { closed: { by: binh, at } } })
    expect(rowValue('Resolved')).toHaveTextContent('Tran Binh')
  })

  it('says the same person reported the fix and closed it', () => {
    renderState('resolved', {
      resolvedAt: at,
      steps: { closed: { by: binh, at }, fix_reported: { by: binh, at } },
    })
    expect(rowValue('Resolved')).toHaveTextContent('Same person who reported the fix')
  })

  it.each([
    ['retest', 'Automatic, because the retest passed'],
    ['covered_scan', 'Automatic, because a scan no longer found it'],
    ['source', 'Automatic, because its source reports it fixed'],
    ['vex', 'Automatic, from a VEX statement'],
    ['import', 'Automatic, from an import'],
  ] as const)('says why the platform closed it: %s', (reason, words) => {
    renderState('resolved', {
      resolvedAt: at,
      steps: { closed: { by: { kind: 'automatic', reason }, at } },
    })
    expect(rowValue('Resolved')).toHaveTextContent(words)
  })

  it('says nobody recorded who, never guesses', () => {
    renderState('false_positive', {
      resolvedAt: at,
      resolvedBy: 'u9',
      steps: { closed: { by: { kind: 'unknown' } } },
    })
    expect(rowValue('Marked false positive')).toHaveTextContent('Nobody recorded who')
  })
})
