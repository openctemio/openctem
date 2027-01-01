import { afterEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, within } from '@testing-library/react'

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

const stored = (view: unknown, digest = 'v1') => ({
  id: ID,
  tool: 'update_findings',
  summary: 'finding.assign: 2 finding',
  summary_code: 'mcp.change',
  summary_params: { view },
  client_name: 'Desk Assistant',
  status: 'pending',
  digest,
  expired: false,
  expires_at: new Date(Date.now() + 300000).toISOString(),
})

const records = [
  { id: 'f1', name: 'SQL injection', severity: 'high' },
  { id: 'f2', name: 'Open redirect', severity: 'high' },
]

/** Opens the page; press answers each press on Confirm. */
function open(
  view: unknown,
  { list = records, press }: { list?: unknown[]; press?: (digest: string) => Response } = {}
) {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (url.endsWith('/records')) return new Response(JSON.stringify({ records: list }))
      if (url.endsWith('/approve') && press) return press(JSON.parse(String(init?.body)).digest)
      return new Response(JSON.stringify(stored(view)))
    })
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

  it('lists the records of any kind, and never a list with some missing', async () => {
    const assets = Array.from({ length: 60 }, (_, i) => ({ id: `a${i}`, name: `host ${i}` }))
    const view = {
      ...assign,
      act: 'asset.retire',
      kind: 'asset',
      count: 60,
      ids: assets.map((a) => a.id),
      by_severity: undefined,
      examples: undefined,
      fields: undefined,
    }
    open(view, { list: assets })
    fireEvent.click(await screen.findByRole('button', { name: 'See all 60' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Show more (10 left)' }))
    expect(await screen.findByText('host 59')).toBeInTheDocument()
  })

  it('says so when the list is not whole', async () => {
    open(assign, { list: records.slice(1) })
    fireEvent.click(await screen.findByRole('button', { name: 'See all 2' }))
    expect(await screen.findByText('Could not load the list.')).toBeInTheDocument()
    expect(screen.queryByText('Open redirect')).toBeNull()
  })

  it('shows the change as it is now, marks what differs and confirms that version', async () => {
    const now = {
      ...assign,
      fields: [{ ...assign.fields![0], old: [{ label: 'Chi', count: 2 }] }],
    }
    const pressed: string[] = []
    open(assign, {
      press: (digest) => {
        pressed.push(digest)
        return digest === 'v1'
          ? new Response(
              JSON.stringify({
                code: 'CONFIRMATION_CHANGED',
                details: { confirmation: stored(now, 'v2') },
              }),
              { status: 409 }
            )
          : new Response(
              JSON.stringify({
                ...stored(now, 'v2'),
                status: 'used',
                result: { outcome: 'done', counts: { done: 2 } },
              })
            )
      },
    })
    fireEvent.click(await screen.findByRole('button', { name: 'Confirm' }))
    expect(await screen.findByText(/nothing was done\. Check it again\./)).toBeInTheDocument()
    expect(screen.getByText('Chi (2)')).toBeInTheDocument()
    // Only the assignee differs.
    expect(screen.getAllByText('Changed')).toHaveLength(1)
    expect(pressed).toEqual(['v1'])
    fireEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    expect(await screen.findByText('2 done')).toBeInTheDocument()
    expect(pressed).toEqual(['v1', 'v2'])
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
    expect(screen.getByText('You may have to sign in again')).toBeInTheDocument()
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

  it('shows both findings of every pair, each with a link, its place, severity and status', async () => {
    open({
      act: 'finding.duplicate',
      kind: 'finding',
      count: 1,
      undo: 'no',
      follows: ['moves'],
      examples: [
        {
          id: 'f1',
          name: '<b>SQL injection</b>',
          severity: 'low',
          status: 'new',
          place: '443/tcp',
          into: {
            id: 'f2',
            name: 'SQL injection in login',
            severity: 'high',
            status: 'confirmed',
            place: '8443/tcp',
          },
        },
      ],
    })
    const closes = (await screen.findByText('Becomes the duplicate'))
      .nextElementSibling as HTMLElement
    const stays = screen.getByText('Stays').nextElementSibling as HTMLElement
    for (const [side, words, href] of [
      [closes, ['<b>SQL injection</b>', '443/tcp', 'Low', 'New'], '/findings/f1'],
      [stays, ['SQL injection in login', '8443/tcp', 'High', 'Confirmed'], '/findings/f2'],
    ] as const) {
      for (const w of words) expect(within(side).getByText(w)).toBeInTheDocument()
      expect(within(side).getByRole('link')).toHaveAttribute('href', href)
    }
    expect(screen.getByText('This cannot be undone')).toBeInTheDocument()
    expect(
      screen.getByText('Comments, evidence and tickets move to the finding that stays')
    ).toBeInTheDocument()
  })
})
