/**
 * The decision queue: from 1024 px the reasons list and the selected reason's
 * pane side by side (the pane takes the rest of the width); below it one pane
 * at a time with Back. Reasons at 0 fold into one "All clear" line, views are
 * always listed, the reason in the address wins, and the pane's body is
 * rendered only for the reason on screen.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'

const vp = vi.hoisted(() => ({ wide: true }))

vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
  useLinkStatus: () => ({ pending: false }),
}))
vi.mock('@/hooks/use-mobile', () => ({ useIsSplitWide: () => vp.wide }))

import {
  DecisionQueue,
  DecisionQueueHeader,
  pickReason,
  type DecisionQueueReason,
} from '../decision-queue'

const REASONS: DecisionQueueReason[] = [
  { id: 'primary', label: 'Validate primary assets', count: 0, href: '/q/primary' },
  { id: 'decide', label: 'Decide monitoring', why: 'Waiting.', count: 413, href: '/q/decide' },
  { id: 'owner', label: 'No owner', count: 1401, href: '/q/owner' },
  { id: 'context', label: 'Criticality not set', count: 0, href: '/q/context' },
  { id: 'all', label: 'All items', kind: 'view', href: '/q/all' },
]

const body = vi.fn((r: DecisionQueueReason) => (
  <>
    <DecisionQueueHeader actions={<button type="button">Act</button>} />
    <div data-testid="body">{r.id}</div>
  </>
))

function renderQueue(selectedId?: string, reasons = REASONS) {
  return render(
    <DecisionQueue
      listLabel="Reasons"
      reasons={reasons}
      selectedId={selectedId}
      backHref="/q"
      backLabel="All reasons"
    >
      {body}
    </DecisionQueue>
  )
}

beforeEach(() => {
  vp.wide = true
  body.mockClear()
})

describe('pickReason', () => {
  it('prefers the reason in the address, then the first with work', () => {
    expect(pickReason(REASONS, 'context')?.id).toBe('context')
    expect(pickReason(REASONS, undefined)?.id).toBe('decide')
    expect(pickReason(REASONS, 'unknown')?.id).toBe('decide')
  })

  it('picks in list order: waits for the counts before a reason with work', () => {
    const early = REASONS.map((r) => (r.id === 'primary' ? { ...r, count: undefined } : r))
    // "decide" already has work, but "primary" before it is still loading.
    expect(pickReason(early, undefined)).toBeNull()
  })

  it('waits for the counts before picking, then falls back to a view', () => {
    const loading = REASONS.map((r) => (r.kind === 'view' ? r : { ...r, count: undefined }))
    expect(pickReason(loading, undefined)).toBeNull()
    const clear = REASONS.map((r) => (r.kind === 'view' ? r : { ...r, count: 0 }))
    expect(pickReason(clear, undefined)?.id).toBe('all')
  })
})

describe('DecisionQueue, wide screen', () => {
  it('shows the list and the first reason with work beside it', () => {
    renderQueue()
    const queue = screen.getByTestId('decision-queue')
    expect(queue).toHaveAttribute('data-layout', 'split')
    const nav = screen.getByRole('navigation', { name: 'Reasons' })
    expect(within(nav).getAllByRole('link').length).toBeGreaterThan(1)
    expect(screen.getByTestId('decision-reason-decide')).toHaveAttribute('aria-current', 'page')
    expect(screen.getByTestId('decision-reason-decide')).toHaveAttribute('href', '/q/decide')
    expect(screen.getByTestId('body')).toHaveTextContent('decide')
    // The body is rendered for the reason on screen only.
    expect(body.mock.calls.every(([r]) => r.id === 'decide')).toBe(true)
    expect(screen.getByRole('heading', { name: 'Decide monitoring' })).toBeInTheDocument()
    expect(screen.getByText('Waiting.', { selector: 'p' })).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'All reasons' })).toBeNull()
  })

  it('folds reasons at 0 into one All clear line and always lists views', () => {
    renderQueue()
    expect(screen.queryByTestId('decision-reason-primary')).toBeNull()
    expect(screen.queryByTestId('decision-reason-context')).toBeNull()
    expect(screen.getByTestId('decision-queue-all-clear')).toHaveTextContent(
      'All clear: Validate primary assets, Criticality not set'
    )
    expect(screen.getByTestId('decision-reason-all')).toBeInTheDocument()
    // A view without a count shows no number and no loading mark.
    expect(screen.getByTestId('decision-count-all')).toBeEmptyDOMElement()
    // Work first, views after, in the caller's order.
    const ids = screen
      .getAllByRole('link')
      .map((a) => a.getAttribute('data-testid'))
      .filter(Boolean)
    expect(ids).toEqual(['decision-reason-decide', 'decision-reason-owner', 'decision-reason-all'])
  })

  it('a reason at 0 in the address is listed and opened, not folded', () => {
    renderQueue('context')
    expect(screen.getByTestId('decision-reason-context')).toHaveAttribute('aria-current', 'page')
    expect(screen.getByTestId('decision-queue-all-clear')).toHaveTextContent(
      'All clear: Validate primary assets'
    )
    expect(screen.getByTestId('body')).toHaveTextContent('context')
  })

  it('shows no pane and asks for nothing while the counts that pick it load', () => {
    renderQueue(
      undefined,
      REASONS.map((r) => ({ ...r, count: undefined }))
    )
    expect(screen.queryByTestId('body')).toBeNull()
    expect(body).not.toHaveBeenCalled()
    expect(screen.queryByTestId('decision-queue-all-clear')).toBeNull()
  })
})

describe('DecisionQueue with nothing to check yet', () => {
  it.each([true, false])('says so instead of "All clear" (wide: %s)', (wide) => {
    vp.wide = wide
    const { container } = render(
      <DecisionQueue
        listLabel="Reasons"
        reasons={REASONS.map((r) => ({ ...r, count: 0 }))}
        selectedId="owner"
        backHref="/q"
        backLabel="All reasons"
        firstRun={{
          title: 'No assets to check yet',
          action: <button type="button">Add asset</button>,
        }}
      >
        {body}
      </DecisionQueue>
    )
    expect(container.querySelector('[data-kind="first-run"]')).toHaveTextContent(
      'No assets to check yet'
    )
    expect(screen.getByRole('button', { name: 'Add asset' })).toBeInTheDocument()
    expect(screen.queryByTestId('decision-queue-all-clear')).toBeNull()
    expect(body).not.toHaveBeenCalled()
  })
})

describe('DecisionQueue, below 1440 px', () => {
  it('the list is the page and nothing else is read', () => {
    vp.wide = false
    renderQueue()
    expect(screen.getByTestId('decision-queue')).toHaveAttribute('data-layout', 'pushed')
    expect(screen.getByRole('navigation', { name: 'Reasons' })).toBeInTheDocument()
    expect(screen.getByTestId('decision-reason-decide')).not.toHaveAttribute('aria-current')
    expect(body).not.toHaveBeenCalled()
  })

  it('a reason in the address opens as a full view with Back to the list', () => {
    vp.wide = false
    renderQueue('owner')
    expect(screen.queryByRole('navigation', { name: 'Reasons' })).toBeNull()
    expect(screen.getByTestId('body')).toHaveTextContent('owner')
    expect(screen.getByRole('link', { name: 'All reasons' })).toHaveAttribute('href', '/q')
  })
})

describe('DecisionQueueHeader', () => {
  it('renders nothing outside a queue', () => {
    const { container } = render(<DecisionQueueHeader />)
    expect(container).toBeEmptyDOMElement()
  })
})
