import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'

import { RunScopeDecisions } from '../run-scope-decisions'

const getMock = vi.fn()
vi.mock('@/lib/api/client', () => ({ get: (url: string) => getMock(url) }))

const show = () =>
  render(
    <SWRConfig
      value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}
    >
      <RunScopeDecisions runId="run-1" />
    </SWRConfig>
  )

const answer = (over: Record<string, unknown>) => ({
  status: 'recorded',
  targets: 0,
  groups: [],
  rules: [],
  ...over,
})

describe('RunScopeDecisions', () => {
  beforeEach(() => {
    getMock.mockReset()
  })

  it('sums up each decision and shows the rule and names on demand', async () => {
    getMock.mockResolvedValue(
      answer({
        recorded_at: '2026-12-30T08:00:00Z',
        targets: 4,
        groups: [
          {
            decision: 'excluded',
            reason: 'excluded',
            rule_id: 'x',
            count: 1,
            names: ['old.example.com'],
          },
          {
            decision: 'in_scope_letter',
            rule_id: 'e',
            count: 3,
            names: ['a.example.com'],
            hidden: 2,
          },
        ],
        rules: [
          { id: 'x', pattern: 'old.example.com' },
          {
            id: 'e',
            target_type: 'domain',
            pattern: '*.example.com',
            max_tier: 't1',
            letter_id: 'l1',
            letter_sha256: 'abc123',
            approved_by: ['Ann Lee'],
            approved_at: '2026-12-01T08:00:00Z',
          },
        ],
      })
    )
    show()
    const summary = await screen.findByTestId('scope-decision-summary')
    expect(getMock).toHaveBeenCalledWith('/api/v1/scan-runs/run-1/scope-decisions')
    expect(summary).toHaveTextContent('3 covered by an authorization letter')
    expect(summary).toHaveTextContent('1 not scanned: excluded')
    expect(screen.queryByText('a.example.com')).not.toBeInTheDocument()

    const groups = screen.getAllByTestId('scope-decision-group')
    await userEvent.click(within(groups[1]).getByRole('button'))
    expect(groups[1]).toHaveTextContent('Ann Lee')
    expect(groups[1]).toHaveTextContent('abc123')
    expect(within(groups[1]).getByText('a.example.com')).toBeInTheDocument()
    expect(groups[1]).toHaveTextContent('2 more targets outside your access')
  })

  it('says when a rule is withheld and when a list was cut', async () => {
    getMock.mockResolvedValue(
      answer({
        targets: 25000,
        unchecked: 5000,
        cut: true,
        groups: [
          {
            decision: 'in_scope_entry',
            rule_id: 'e',
            count: 20000,
            names: ['a.example.com'],
            cut: true,
          },
        ],
        rules: [{ id: 'e', withheld: true }],
      })
    )
    show()
    const group = await screen.findByTestId('scope-decision-group')
    expect(screen.getByTestId('run-scope-decisions')).toHaveTextContent('5,000')
    await userEvent.click(within(group).getByRole('button'))
    expect(group).toHaveTextContent('You do not have access to this rule')
    expect(group).toHaveTextContent('1 of 20,000')
  })

  it.each([
    ['missing', 'The record is missing'],
    ['partial', 'only the scope in force'],
    ['none', 'No record for this run'],
  ])('says plainly that the record is %s', async (status, text) => {
    getMock.mockResolvedValue(answer({ status }))
    show()
    expect(await screen.findByText(new RegExp(text))).toBeInTheDocument()
    expect(screen.queryByTestId('scope-decision-group')).not.toBeInTheDocument()
  })

  it('offers a retry when the read fails', async () => {
    getMock.mockRejectedValue(Object.assign(new Error('boom'), { statusCode: 500 }))
    show()
    expect(await screen.findByRole('button', { name: /retry|try again/i })).toBeInTheDocument()
  })
})
