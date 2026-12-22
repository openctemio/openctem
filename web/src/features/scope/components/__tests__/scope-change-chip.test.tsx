import { act, render, screen } from '@testing-library/react'
import { SWRConfig, useSWRConfig } from 'swr'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { get } from '@/lib/api/client'
import { ScopeChangeChip } from '../scope-change-chip'

vi.mock('@/lib/api/client', () => ({ get: vi.fn() }))
const answer = vi.mocked(get)

function draw(onApplied?: () => void) {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
      <ScopeChangeChip onApplied={onApplied} />
    </SWRConfig>
  )
}

describe('ScopeChangeChip', () => {
  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    answer.mockReset()
    return () => vi.useRealTimers()
  })

  it('says nothing when no change is being applied', async () => {
    answer.mockResolvedValue({ applying: false, failing: false })
    const { container } = draw()
    await act(() => vi.advanceTimersByTimeAsync(50))
    expect(answer).toHaveBeenCalled()
    expect(container).toBeEmptyDOMElement()
  })

  it('says a change is being applied, then reads the list again once it is', async () => {
    const onApplied = vi.fn()
    answer.mockResolvedValue({ applying: true, failing: false })
    draw(onApplied)
    expect(await screen.findByText('Applying your scope change')).toBeInTheDocument()
    expect(onApplied).not.toHaveBeenCalled()
    answer.mockResolvedValue({ applying: false, failing: false })
    await act(() => vi.advanceTimersByTimeAsync(4000))
    expect(screen.queryByText('Applying your scope change')).toBeNull()
    expect(onApplied).toHaveBeenCalledTimes(1)
  })

  it('follows a change made while the page is open', async () => {
    const onApplied = vi.fn()
    let again: () => Promise<unknown> = async () => {}
    function Mutate() {
      const { mutate } = useSWRConfig()
      again = () => mutate('/api/v1/scope/effects')
      return null
    }
    answer.mockResolvedValue({ applying: false, failing: false })
    render(
      <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
        <Mutate />
        <ScopeChangeChip onApplied={onApplied} />
      </SWRConfig>
    )
    await act(() => vi.advanceTimersByTimeAsync(50))
    answer.mockResolvedValue({ applying: true, failing: false })
    await act(() => again())
    expect(await screen.findByText('Applying your scope change')).toBeInTheDocument()
    answer.mockResolvedValue({ applying: false, failing: false })
    await act(() => vi.advanceTimersByTimeAsync(4000))
    expect(onApplied).toHaveBeenCalledTimes(1)
  })

  it('says when a change could not be applied yet', async () => {
    answer.mockResolvedValue({ applying: true, failing: true })
    draw()
    expect(await screen.findByText('Scope change not applied yet, trying again')).toBeVisible()
  })
})
