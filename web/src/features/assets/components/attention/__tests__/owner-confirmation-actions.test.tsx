/**
 * Needs attention › Owner not confirmed: "Yes, mine" answers at once; "Not mine"
 * asks first (with an optional note) and says the owners stay; every asset is
 * sent in batches of the API's limit; assets left out are reported; a refusal
 * shows the API's message; the counts are re-read through onDone.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { act, fireEvent, render, screen } from '@testing-library/react'

const state = vi.hoisted(() => ({
  calls: [] as { url: string; body: { asset_ids: string[]; answer: string; note?: string } }[],
  skip: 0,
  fail: undefined as Error | undefined,
}))

vi.mock('@/lib/api/client', () => ({
  post: async (url: string, body: { asset_ids: string[]; answer: string; note?: string }) => {
    if (state.fail) throw state.fail
    state.calls.push({ url, body })
    return { answered: body.asset_ids.length - state.skip, skipped: state.skip }
  },
}))
const toast = vi.hoisted(() => ({ success: vi.fn(), warning: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast }))

import { useOwnerConfirmationActions } from '../owner-confirmation-actions'

function Harness({ ids, onDone }: { ids: string[]; onDone: () => void }) {
  const a = useOwnerConfirmationActions({ ids, onDone })
  return (
    <>
      {a.actions}
      {a.dialogs}
    </>
  )
}

beforeEach(() => {
  state.calls = []
  state.skip = 0
  state.fail = undefined
  Object.values(toast).forEach((f) => f.mockClear())
})

describe('useOwnerConfirmationActions', () => {
  it('Yes, mine answers at once, in batches of 200, and re-reads the counts', async () => {
    const ids = Array.from({ length: 450 }, (_, i) => `a${i}`)
    const onDone = vi.fn()
    render(<Harness ids={ids} onDone={onDone} />)
    await act(async () => screen.getByTestId('owner-answer-mine').click())
    expect(state.calls.map((c) => c.body.asset_ids.length)).toEqual([200, 200, 50])
    expect(
      state.calls.every(
        (c) => c.body.answer === 'mine' && c.url.endsWith('/owner-confirmation/bulk')
      )
    ).toBe(true)
    expect(toast.success).toHaveBeenCalledTimes(1)
    expect(onDone).toHaveBeenCalledTimes(1)
  })

  it('Not mine asks first, says the owners stay, and sends the note', async () => {
    const onDone = vi.fn()
    render(<Harness ids={['a', 'b']} onDone={onDone} />)
    await act(async () => screen.getByTestId('owner-answer-not-mine').click())
    expect(state.calls).toEqual([])
    expect(
      screen.getByText('They stay the owner until an administrator changes it.')
    ).toBeInTheDocument()
    fireEvent.change(screen.getByRole('textbox'), { target: { value: 'moved teams' } })
    await act(async () => screen.getByRole('button', { name: 'Not mine' }).click())
    expect(state.calls).toHaveLength(1)
    expect(state.calls[0].body).toEqual({
      asset_ids: ['a', 'b'],
      answer: 'not_mine',
      note: 'moved teams',
    })
    expect(onDone).toHaveBeenCalledTimes(1)
  })

  it('Not mine works without a note', async () => {
    render(<Harness ids={['a']} onDone={vi.fn()} />)
    await act(async () => screen.getByTestId('owner-answer-not-mine').click())
    await act(async () => screen.getByRole('button', { name: 'Not mine' }).click())
    expect(state.calls[0].body).toEqual({ asset_ids: ['a'], answer: 'not_mine' })
  })

  it('reports the assets that were left out', async () => {
    state.skip = 1
    render(<Harness ids={['a', 'b']} onDone={vi.fn()} />)
    await act(async () => screen.getByTestId('owner-answer-mine').click())
    expect(toast.warning).toHaveBeenCalledTimes(1)
  })

  it('shows a refusal and does not re-read', async () => {
    state.fail = new Error('boom')
    const onDone = vi.fn()
    render(<Harness ids={['a']} onDone={onDone} />)
    await act(async () => screen.getByTestId('owner-answer-mine').click())
    expect(toast.error).toHaveBeenCalledTimes(1)
    expect(onDone).not.toHaveBeenCalled()
  })
})
