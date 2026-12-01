/**
 * ProofMethodList: the one list of ways to prove something.
 * - recommended first, unavailable last, otherwise the given order
 * - one primary: the first enabled main action of a method not passed or running
 * - a state in words with its icon, never colour alone; no middot separators
 */

import { describe, it, expect, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { ClipboardCheck, RefreshCw } from 'lucide-react'
import {
  ProofMethodList,
  orderProofMethods,
  primaryProofAction,
  type ProofMethod,
} from '../proof-methods'

const mobile = vi.hoisted(() => ({ value: false }))
vi.mock('@/hooks/use-mobile', () => ({ useIsMobile: () => mobile.value }))

const retest = (over: Partial<ProofMethod> = {}): ProofMethod => ({
  key: 'retest',
  name: 'Retest',
  state: 'available',
  why: 'Re-runs the check.',
  actions: [{ id: 'retest', label: 'Retest now', icon: RefreshCw, main: true, onSelect: vi.fn() }],
  ...over,
})

const review = (over: Partial<ProofMethod> = {}): ProofMethod => ({
  key: 'evidence_review',
  name: 'Evidence review',
  state: 'available',
  actions: [
    {
      id: 'checklist',
      label: 'Open checklist',
      icon: ClipboardCheck,
      main: true,
      onSelect: vi.fn(),
    },
  ],
  ...over,
})

describe('orderProofMethods', () => {
  it('puts the recommended method first and unavailable ones last', () => {
    const out = orderProofMethods([
      { key: 'a', state: 'unavailable' },
      { key: 'b', state: 'available' },
      { key: 'c', state: 'available', recommended: true },
      { key: 'd', state: 'failed' },
    ] as Array<Pick<ProofMethod, 'state' | 'recommended'> & { key: string }>)
    expect(out.map((m) => m.key)).toEqual(['c', 'b', 'd', 'a'])
  })
})

describe('primaryProofAction', () => {
  it('skips passed and running methods and disabled actions', () => {
    expect(primaryProofAction([retest({ state: 'passed' }), review()])).toEqual({
      method: 'evidence_review',
      action: 'checklist',
    })
    expect(
      primaryProofAction([
        retest({
          actions: [
            {
              id: 'retest',
              label: 'Retest now',
              icon: RefreshCw,
              main: true,
              disabledReason: 'busy',
              onSelect: vi.fn(),
            },
          ],
        }),
      ])
    ).toBeNull()
  })
})

describe('ProofMethodList', () => {
  it('renders each state in words, the reason of an unavailable method, and one primary', async () => {
    const onRetest = vi.fn()
    render(
      <ProofMethodList
        label="Ways to prove the fix"
        methods={[
          review({ state: 'running', stateLabel: 'In progress: 2 of 3' }),
          retest({
            actions: [
              {
                id: 'retest',
                label: 'Retest now',
                icon: RefreshCw,
                main: true,
                onSelect: onRetest,
              },
            ],
          }),
          {
            key: 'safe_check',
            name: 'Reachability check',
            state: 'unavailable',
            why: 'The asset has no network address',
          },
        ]}
      />
    )
    const list = screen.getByRole('list', { name: 'Ways to prove the fix' })
    const rows = within(list).getAllByRole('listitem')
    expect(rows.map((r) => r.getAttribute('data-method'))).toEqual([
      'evidence_review',
      'retest',
      'safe_check',
    ])
    expect(within(rows[0]).getByText('In progress: 2 of 3')).toBeInTheDocument()
    expect(within(rows[2]).getByText('Not available')).toBeInTheDocument()
    expect(within(rows[2]).getByText('The asset has no network address')).toBeInTheDocument()
    // A running method is not the next step: the retest is.
    const primary = list.querySelectorAll('[data-primary="true"]')
    expect(primary).toHaveLength(1)
    expect(primary[0]).toHaveTextContent('Retest now')
    await userEvent.click(primary[0] as HTMLElement)
    expect(onRetest).toHaveBeenCalledTimes(1)
    expect(list.textContent).not.toMatch(/·/)
  })

  it('shows no primary when asked not to', () => {
    render(<ProofMethodList label="x" methods={[retest()]} noPrimary />)
    expect(document.querySelector('[data-primary="true"]')).toBeNull()
    expect(screen.getByRole('button', { name: /Retest now/ })).toBeInTheDocument()
  })

  it('a phone shows a single other action as a labelled button, not an icon-only menu', () => {
    mobile.value = true
    try {
      render(<ProofMethodList label="x" methods={[retest()]} noPrimary />)
      const btn = screen.getByRole('button', { name: /Retest now/ })
      expect(btn).toHaveTextContent('Retest now')
      expect(screen.queryByRole('button', { name: 'Actions for Retest' })).toBeNull()
    } finally {
      mobile.value = false
    }
  })
})
