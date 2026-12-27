import { afterEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'

import { ConfirmView } from '../components/confirm-view'
import type { ChangeView } from '../lib/change-view'

const ID = '0199b6a0-1c2d-7e3f-8a9b-0c1d2e3f4a5b'

vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', name: 'Acme', slug: 'acme', role: 'member' } }),
}))

const assign: ChangeView = {
  act: 'finding.assign',
  kind: 'finding',
  count: 2,
  ids: ['f1', 'f2'],
  by_severity: { high: 2 },
  examples: [{ id: 'f1', name: '<b>SQL injection</b>', severity: 'high' }],
  fields: [
    {
      name: 'assignee',
      type: 'person',
      old: [
        { empty: true, count: 1 },
        { label: 'An', count: 1 },
      ],
      new: { value: 'u1', label: 'Binh' },
    },
  ],
  undo: 'yes',
}

function open(view: unknown) {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL) =>
      String(input).includes('/api/v1/findings?')
        ? new Response(
            JSON.stringify({
              data: [
                { id: 'f1', title: 'SQL injection', severity: 'high' },
                { id: 'f2', title: 'Open redirect', severity: 'high' },
              ],
            })
          )
        : new Response(
            JSON.stringify({
              id: ID,
              tool: 'update_findings',
              summary: 'finding.assign: 2 finding',
              summary_code: 'mcp.change',
              summary_params: { view },
              client_name: 'Desk Assistant',
              status: 'pending',
              expired: false,
              expires_at: new Date(Date.now() + 300000).toISOString(),
            })
          )
    )
  )
  render(<ConfirmView id={ID} />)
}

describe('ChangeCard', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('shows what changes, from which value to which, and every record', async () => {
    open(assign)
    expect(await screen.findByText('Assign 2 findings')).toBeInTheDocument()
    expect(screen.getByText('Nothing (1), An (1)')).toBeInTheDocument()
    expect(screen.getByText('Binh')).toBeInTheDocument()
    expect(screen.getByText('<b>SQL injection</b>')).toBeInTheDocument()
    expect(screen.getByText('You can undo this')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'See all 2' }))
    expect(await screen.findByText('Open redirect')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeEnabled()
  })

  it('names what is lost, what is left out and a receiver outside the organization', async () => {
    open({
      ...assign,
      act: 'finding.delete',
      fields: undefined,
      lost: [{ what: 'comments', count: 3 }],
      left_out: [{ what: 'not_found', count: 1 }],
      sends_to: [{ name: 'someone@example.com', outside: true }],
      undo: 'no',
      sign_in_again: true,
    })
    expect(await screen.findByText('Delete 2 findings for good')).toBeInTheDocument()
    expect(screen.getByText('3 comments')).toBeInTheDocument()
    expect(screen.getByText('1 not found, or not yours to open')).toBeInTheDocument()
    expect(screen.getByText('outside your organization')).toBeInTheDocument()
    expect(screen.getByText('This cannot be undone')).toBeInTheDocument()
    expect(screen.getByText('You sign in again to confirm')).toBeInTheDocument()
  })

  it.each([
    ['an act without words', { act: 'finding.approve' }],
    ['a value it does not know', { surprise: 'x' }],
    ['ids that do not add up', { ids: ['f1'] }],
    ['severities that do not add up', { by_severity: { high: 1 } }],
    ['a field without words', { fields: [{ name: 'password', type: 'text', new: {} }] }],
    ['a loss without words', { lost: [{ what: 'things', count: 1 }] }],
    [
      'values of records that are not shown',
      { examples: [{ id: 'f1', name: 'x', fields: assign.fields }] },
    ],
  ])('offers no Confirm for %s', async (_, spoil) => {
    open({ ...assign, ...spoil })
    expect(await screen.findByText(/cannot show the change in full/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull()
  })
})
