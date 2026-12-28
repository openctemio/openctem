/**
 * /attack-surface/review as a decision queue: the scope decisions are one
 * reasons list (addresses, names outside every entry, confirmed not in scope,
 * the waiting names by rule), with "All waiting names" and "Not ours" as
 * entries of the same list instead of a hidden toggle. Old deep links keep
 * working: ?all=1 opens the waiting names, ?tab=rejected opens Not ours,
 * ?reason=<rule> opens that rule's names (listed even at 0). Reasons at 0
 * fold into "All clear".
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'

const state = vi.hoisted(() => ({
  queue: [] as { view?: string; reason?: string }[],
  cards: {
    total: 2,
    name_rules: 3,
    can_add: true,
    cards: [
      { kind: 'addresses_behind_names', count: 4, groups: [] },
      { kind: 'confirmed_out_of_scope', count: 0, assets: [] },
    ],
  } as Record<string, unknown>,
  attribution: {
    needs_review: 9,
    candidate: 1,
    rejected: 5,
    review_by_reason: { certificate_san: 6, tenant_scanned: 0 },
  } as Record<string, unknown>,
}))

vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
  useLinkStatus: () => ({ pending: false }),
}))
vi.mock('@/hooks/use-mobile', () => ({ useIsSplitWide: () => true }))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => true }),
}))
vi.mock('../../hooks/use-easm-suggestions', () => ({
  useEASMSuggestions: () => ({ cards: state.cards, isLoading: false, mutate: vi.fn() }),
  refreshEASMSuggestions: vi.fn(),
}))
vi.mock('../../hooks/use-easm-summary', () => ({
  useEASMSummary: () => ({
    summary: {
      attribution: state.attribution,
    },
  }),
}))
vi.mock('../easm-review-queue', () => ({
  EASMReviewQueue: (p: { view?: string; reason?: string }) => {
    state.queue.push(p)
    return <div data-testid="names" data-view={p.view ?? 'review'} data-reason={p.reason ?? ''} />
  },
}))
vi.mock('../easm-address-groups', () => ({
  AddressGroupsCard: () => <div data-testid="addresses-pane" />,
}))
vi.mock('../easm-rule-suggestions', () => ({
  EASMRuleSuggestions: () => <div data-testid="rules-pane" />,
}))

const { ReviewWorkspace, selectedReviewReason } = await import('../review-workspace')

const at = (qs: string) => window.history.replaceState(null, '', `/attack-surface/review${qs}`)

beforeEach(() => {
  state.queue = []
  at('')
})

describe('selectedReviewReason', () => {
  it('maps the old links onto the reasons list', () => {
    expect(selectedReviewReason({ reason: '', tab: 'rejected', all: '0' })).toBe('rejected')
    expect(selectedReviewReason({ reason: '', tab: '', all: '1' })).toBe('waiting')
    expect(selectedReviewReason({ reason: 'certificate_san', tab: '', all: '0' })).toBe(
      'certificate_san'
    )
    expect(selectedReviewReason({ reason: '', tab: '', all: '0' })).toBeUndefined()
  })
})

describe('Review decision queue', () => {
  it('lists the decisions with work, the views, and folds zeros into All clear', () => {
    render(<ReviewWorkspace />)
    const ids = screen
      .getAllByRole('link')
      .map((a) => a.getAttribute('data-testid'))
      .filter(Boolean)
    expect(ids).toEqual([
      'decision-reason-addresses',
      'decision-reason-rules',
      'decision-reason-certificate_san',
      'decision-reason-waiting',
      'decision-reason-rejected',
    ])
    expect(screen.getByTestId('decision-queue-all-clear')).toHaveTextContent(
      'Confirmed, not in scope'
    )
    expect(screen.getByText('3 reasons need a decision')).toBeInTheDocument()
    // The first reason with work opens beside the list.
    expect(screen.getByTestId('addresses-pane')).toBeInTheDocument()
    expect(screen.getByTestId('decision-reason-rejected')).toHaveAttribute(
      'href',
      '/attack-surface/review?reason=rejected'
    )
  })

  it.each([
    [{}, true],
    // Everything found was decided: that is work done.
    [{ confirmed: 3 }, false],
  ])('nothing found yet is not "nothing waits" (%o)', (attribution, firstRun) => {
    const before = { cards: state.cards, attribution: state.attribution }
    state.cards = { total: 0, name_rules: 0, cards: [] }
    state.attribution = attribution
    const { container } = render(<ReviewWorkspace />)
    Object.assign(state, before)
    expect(!!container.querySelector('[data-kind="first-run"]')).toBe(firstRun)
    expect(!!screen.queryByText('Nothing waits for a decision')).toBe(!firstRun)
    expect(!!screen.queryByTestId('decision-queue-all-clear')).toBe(!firstRun)
    // The section's pages hold still: the lead row is there either way.
    expect(container.querySelectorAll('[data-slot="page-lead"]')).toHaveLength(1)
  })

  it.each([
    ['?tab=rejected', 'rejected', 'rejected', ''],
    ['?all=1', 'waiting', 'review', ''],
    ['?reason=certificate_san', 'certificate_san', 'review', 'certificate_san'],
    ['?reason=matches_scope_target', 'matches_scope_target', 'review', 'matches_scope_target'],
  ])('%s opens %s', (qs, id, view, reason) => {
    at(qs)
    render(<ReviewWorkspace />)
    expect(screen.getByTestId(`decision-reason-${id}`)).toHaveAttribute('aria-current', 'page')
    const names = screen.getByTestId('names')
    expect(names).toHaveAttribute('data-view', view)
    expect(names).toHaveAttribute('data-reason', reason)
  })
})
