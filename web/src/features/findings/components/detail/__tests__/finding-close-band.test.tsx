import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { FindingCloseBand } from '../finding-close-band'

let proposal: Record<string, unknown> | null = null
let loadError: unknown
let perms: string[] = []
const mutate = vi.fn()
const decide = vi.fn()
const writeStatus = vi.fn()
const toastSuccess = vi.fn()
const toastWarning = vi.fn()

vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({
    t: (_k: string, fallback?: string, vars?: Record<string, string | number>) =>
      (fallback ?? _k).replace(/\{(\w+)\}/g, (_m, v) => String(vars?.[v] ?? '')),
    locale: 'en',
  }),
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: (p: string) => perms.includes(p) }),
}))
vi.mock('@/lib/permissions', () => ({
  Permission: { FindingsVerify: 'findings:verify', FindingsStatus: 'findings:status' },
}))
vi.mock('sonner', () => ({
  toast: {
    success: (...a: unknown[]) => toastSuccess(...a),
    warning: (...a: unknown[]) => toastWarning(...a),
    error: vi.fn(),
  },
}))
vi.mock('../../../api/use-findings-api', () => ({
  useClosureProposal: () => ({
    data: loadError ? undefined : { proposal },
    error: loadError,
    mutate,
  }),
}))
vi.mock('../../../api/triage-api', () => ({
  writeFindingStatus: (...a: unknown[]) => writeStatus(...a),
}))
vi.mock('@/features/closure-review/api', () => ({
  decideClosureProposals: (...a: unknown[]) => decide(...a),
  refreshClosureReview: vi.fn(),
}))

const day = 24 * 60 * 60 * 1000
const waiting = (over: Record<string, unknown> = {}) => ({
  id: 'p1',
  method: 'covered_scan',
  tool: 'nuclei',
  evidence_at: new Date().toISOString(),
  looks: 4,
  clean_since: new Date(Date.now() - 11 * day - 1000).toISOString(),
  came_back: 0,
  ...over,
})

beforeEach(() => {
  proposal = null
  loadError = undefined
  perms = []
  mutate.mockReset()
  decide.mockReset().mockResolvedValue({ applied: ['p1'], skipped: {}, finding_ids: ['f1'] })
  writeStatus.mockReset().mockResolvedValue(undefined)
  toastSuccess.mockReset()
  toastWarning.mockReset()
})

describe('FindingCloseBand', () => {
  it('shows nothing when nothing waits', () => {
    const { container } = render(<FindingCloseBand findingId="f1" />)
    expect(container).toBeEmptyDOMElement()
  })

  it('shows nothing and claims nothing when the read fails', () => {
    loadError = new Error('boom')
    proposal = waiting()
    const { container } = render(<FindingCloseBand findingId="f1" />)
    expect(container).toBeEmptyDOMElement()
  })

  it('offers Close and Keep open to who may decide', () => {
    proposal = waiting()
    perms = ['findings:verify']
    render(<FindingCloseBand findingId="f1" />)
    expect(screen.getByText('The last 4 scans did not find it.')).toBeInTheDocument()
    expect(screen.getByText(/Clean 11 days, nuclei, last /)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Close' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Keep open' })).toBeInTheDocument()
    expect(screen.queryByText(/will close it/)).not.toBeInTheDocument()
  })

  it('lets the band fill its box, so the buttons end at its padding', () => {
    perms = ['findings:verify']
    proposal = waiting()
    render(<FindingCloseBand findingId="f1" />)
    const row = screen.getByRole('button', { name: 'Close' }).parentElement!.parentElement!
    // The body is muted text, which the base layer stops at the reading
    // measure: a row with buttons must opt out of it.
    expect(row.parentElement).toHaveClass('max-w-none')
  })

  it('says who closes it to who may not', () => {
    proposal = waiting()
    render(<FindingCloseBand findingId="f1" />)
    expect(screen.getByText('An owner or administrator will close it.')).toBeInTheDocument()
    expect(screen.queryByRole('button')).not.toBeInTheDocument()
  })

  it.each([
    ['covered_scan', 1, 'The last scan did not find it.'],
    ['source_reported', 1, 'nuclei reports it as fixed.'],
    ['ci_default_branch', 2, 'The last 2 default branch scans did not find it.'],
    ['retest_verified', 1, 'A retest confirmed the fix.'],
    ['obsolete_asset', 1, 'The asset is retired.'],
    ['claimed_fix_scan', 1, 'A fix was reported and a scan agrees.'],
  ])('says in one sentence why: %s', (method, looks, sentence) => {
    proposal = waiting({ method, looks })
    render(<FindingCloseBand findingId="f1" />)
    expect(screen.getByText(sentence)).toBeInTheDocument()
  })

  it('leaves the count out when it was never counted', () => {
    proposal = waiting({ looks: null })
    render(<FindingCloseBand findingId="f1" />)
    expect(screen.getByText('The latest scan did not find it.')).toBeInTheDocument()
  })

  it('says how often it came back', () => {
    proposal = waiting({ came_back: 2 })
    render(<FindingCloseBand findingId="f1" />)
    expect(screen.getByText('Came back 2 times')).toBeInTheDocument()
  })

  it('closes the exact proposal shown and offers Reopen', async () => {
    proposal = waiting()
    perms = ['findings:verify', 'findings:status']
    const onDecided = vi.fn()
    render(<FindingCloseBand findingId="f1" onDecided={onDecided} />)
    fireEvent.click(screen.getByRole('button', { name: 'Close' }))
    await waitFor(() =>
      expect(decide).toHaveBeenCalledWith({ proposal_ids: ['p1'], decision: 'confirm' })
    )
    await waitFor(() => expect(onDecided).toHaveBeenCalled())
    const [message, opts] = toastSuccess.mock.calls[0] as [
      string,
      { action: { label: string; onClick: () => void } },
    ]
    expect(message).toBe('Finding closed')
    expect(opts.action.label).toBe('Reopen')
    opts.action.onClick()
    await waitFor(() => expect(writeStatus).toHaveBeenCalledWith('f1', { status: 'confirmed' }))
  })

  it('offers no Reopen to who may not change a status', async () => {
    proposal = waiting()
    perms = ['findings:verify']
    render(<FindingCloseBand findingId="f1" />)
    fireEvent.click(screen.getByRole('button', { name: 'Close' }))
    await waitFor(() => expect(toastSuccess).toHaveBeenCalled())
    expect(toastSuccess.mock.calls[0][1]).toBeUndefined()
  })

  it('says so when the finding came back before the click', async () => {
    proposal = waiting()
    perms = ['findings:verify']
    decide.mockResolvedValue({ applied: [], skipped: { p1: 'not_eligible' }, finding_ids: [] })
    render(<FindingCloseBand findingId="f1" />)
    fireEvent.click(screen.getByRole('button', { name: 'Close' }))
    await waitFor(() => expect(toastWarning).toHaveBeenCalled())
    expect(toastSuccess).not.toHaveBeenCalled()
    expect(mutate).toHaveBeenCalled()
  })

  it('asks for a reason to keep it open', async () => {
    proposal = waiting()
    perms = ['findings:verify']
    render(<FindingCloseBand findingId="f1" />)
    fireEvent.click(screen.getByRole('button', { name: 'Keep open' }))
    expect(decide).not.toHaveBeenCalled()
    await screen.findByText('Keep this finding open?')
    const buttons = screen.getAllByRole('button', { name: 'Keep open' })
    fireEvent.click(buttons[buttons.length - 1])
    await waitFor(() =>
      expect(decide).toHaveBeenCalledWith({
        proposal_ids: ['p1'],
        decision: 'dismiss',
        reason: 'still_present_manual_check',
        note: undefined,
      })
    )
  })
})
