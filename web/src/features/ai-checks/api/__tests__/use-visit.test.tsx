import { fireEvent, renderHook } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { aiCheck } from '../../__tests__/fixtures'
import type { AICheck } from '../../types'

const post = vi.fn()
vi.mock('@/lib/api/client', () => ({
  get: vi.fn(),
  patch: vi.fn(),
  post: (...a: unknown[]) => post(...a),
}))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: null }) }))

const { useVisit } = await import('../use-visit')

const open = (check: AICheck | undefined = aiCheck()) =>
  renderHook(({ c }) => useVisit(c), { initialProps: { c: check as AICheck | undefined } })
const visible = (state: DocumentVisibilityState) =>
  vi.spyOn(document, 'visibilityState', 'get').mockReturnValue(state)
const loadedBy = (type: string) =>
  vi
    .spyOn(performance, 'getEntriesByType')
    .mockReturnValue([{ type }] as unknown as PerformanceEntryList)

beforeEach(() => {
  vi.useFakeTimers()
  sessionStorage.clear()
  post.mockReset().mockResolvedValue(undefined)
  visible('visible')
  loadedBy('navigate')
})
afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
})

// server/docs/specs/ai-check-findings.md, POST /{id}/visits
describe('telling that a person has a check open', () => {
  it('says it once when the page is opened', () => {
    open()
    expect(post.mock.calls).toEqual([['/api/v1/findings/ai-checks/c1/visits']])
  })

  it('reading the check again says nothing', () => {
    const page = open()
    vi.advanceTimersByTime(10 * 3_600_000)
    page.rerender({ c: aiCheck({ used_tokens: 9 }) })
    expect(post).toHaveBeenCalledOnce()
  })

  it('a click or a key says it again, at most once an hour', () => {
    open()
    fireEvent.pointerDown(document.body)
    fireEvent.keyDown(document.body, { key: 'j' })
    expect(post).toHaveBeenCalledOnce()
    vi.advanceTimersByTime(3_600_001)
    fireEvent.keyDown(document.body, { key: 'j', repeat: true })
    expect(post).toHaveBeenCalledOnce()
    fireEvent.keyDown(document.body, { key: 'j' })
    fireEvent.pointerDown(document.body)
    expect(post).toHaveBeenCalledTimes(2)
  })

  it('another page of the same check within the hour says nothing', () => {
    open().unmount()
    open()
    expect(post).toHaveBeenCalledOnce()
  })

  it('before the start every opening says it: the settings may have changed', () => {
    const ready = aiCheck({ state: 'ready' })
    open(ready).unmount()
    open(ready)
    expect(post).toHaveBeenCalledTimes(2)
    fireEvent.pointerDown(document.body)
    expect(post).toHaveBeenCalledTimes(2)
  })

  it('tells the page when the server knows, so that it reads the check again', async () => {
    const told = vi.fn()
    renderHook(() => useVisit(aiCheck({ state: 'ready' }), told))
    expect(told).not.toHaveBeenCalled()
    await vi.runAllTimersAsync()
    expect(told).toHaveBeenCalledOnce()
  })

  it('each check has its own hour', () => {
    open()
    open(aiCheck({ id: 'c2' }))
    expect(post).toHaveBeenCalledTimes(2)
  })

  it('a tab in the background says nothing, not even later by itself', () => {
    visible('hidden')
    open()
    visible('visible')
    fireEvent(document, new Event('visibilitychange'))
    expect(post).not.toHaveBeenCalled()
    fireEvent.pointerDown(document.body)
    expect(post).toHaveBeenCalledOnce()
  })

  it('a page that reloaded by itself waits for a click or a key', () => {
    loadedBy('reload')
    open()
    expect(post).not.toHaveBeenCalled()
    fireEvent.keyDown(document.body, { key: 'Tab' })
    expect(post).toHaveBeenCalledOnce()
  })

  it.each(['done', 'stopped'] as const)('a check that is %s needs nobody', (state) => {
    open(aiCheck({ state }))
    fireEvent.pointerDown(document.body)
    expect(post).not.toHaveBeenCalled()
  })

  it("an error is nobody's business", async () => {
    post.mockRejectedValue(new Error('boom'))
    open()
    await vi.runAllTimersAsync()
    expect(post).toHaveBeenCalledOnce()
  })
})
