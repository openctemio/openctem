import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { FindingDecisionReviewBand } from '../finding-decision-review-band'

let items: unknown[] | undefined
let perms: string[] = []
const mutate = vi.fn()
const keep = vi.fn()

vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({
    t: (_k: string, fallback?: string, vars?: Record<string, string>) =>
      (fallback ?? _k).replace(/\{(\w+)\}/g, (_m, v) => vars?.[v] ?? ''),
    locale: 'en',
  }),
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: (p: string) => perms.includes(p) }),
}))
vi.mock('@/lib/permissions', () => ({ Permission: { FindingsApprove: 'findings:approve' } }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('../../../api/use-findings-api', () => ({
  useFindingDecisionReviews: () => ({ data: items === undefined ? undefined : { items }, mutate }),
  keepFindingDecision: (...args: unknown[]) => keep(...args),
}))

const flag = {
  reason: 'material_change',
  decision_status: 'false_positive',
  raised_at: new Date().toISOString(),
  signals: ['kev_added'],
}

beforeEach(() => {
  items = undefined
  perms = []
  mutate.mockReset()
  keep.mockReset()
})

describe('FindingDecisionReviewBand', () => {
  it('shows nothing when the decision is not in question', () => {
    items = []
    const { container } = render(<FindingDecisionReviewBand findingId="f1" />)
    expect(container).toBeEmptyDOMElement()
  })

  it('says in plain words why the decision needs a second look, without the keep button for a reader', () => {
    items = [flag]
    render(<FindingDecisionReviewBand findingId="f1" />)
    expect(screen.getByText('Marked not a real issue: needs a second look')).toBeInTheDocument()
    expect(screen.getByTestId('decision-review-reasons')).toHaveTextContent(
      'It became riskier since the decision.'
    )
    expect(screen.queryByRole('button', { name: 'Still not a real issue' })).not.toBeInTheDocument()
  })

  it('keeps the decision with a note for an approver', async () => {
    items = [flag]
    perms = ['findings:approve']
    keep.mockResolvedValue({ cleared: ['material_change'] })
    const onKept = vi.fn()
    render(<FindingDecisionReviewBand findingId="f1" onKept={onKept} />)
    fireEvent.click(screen.getByRole('button', { name: 'Still not a real issue' }))
    const confirm = await screen.findByRole('button', { name: 'Keep decision' })
    // A note is required (10 characters at least).
    expect(confirm).toBeDisabled()
    fireEvent.change(screen.getByRole('textbox'), {
      target: { value: 'the input is still a constant' },
    })
    expect(confirm).toBeEnabled()
    fireEvent.click(confirm)
    await waitFor(() => expect(keep).toHaveBeenCalledWith('f1', 'the input is still a constant'))
    await waitFor(() => expect(onKept).toHaveBeenCalled())
    expect(mutate).toHaveBeenCalled()
  })

  it('names an accepted risk and offers Keep decision', () => {
    items = [{ ...flag, reason: 'acceptance_exceeds_cap', decision_status: 'accepted' }]
    perms = ['findings:approve']
    render(<FindingDecisionReviewBand findingId="f1" />)
    expect(screen.getByText('Accepted risk: needs a second look')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Keep decision' })).toBeInTheDocument()
  })
})
