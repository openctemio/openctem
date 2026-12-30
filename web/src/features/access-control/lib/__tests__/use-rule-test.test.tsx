/** Testing a rule says out of how many; a failed test is never "0 match". */
import { act, renderHook } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const request = vi.hoisted(() => vi.fn())
vi.mock('@/lib/api/client', () => ({ fetcherWithOptions: request }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() } }))

import { toast } from 'sonner'

import { useRuleTest } from '../use-rule-test'

const answer = (matching: number, examined: number, total: number, complete: boolean) => ({
  matching_findings: matching,
  examined,
  total,
  complete,
})

async function run() {
  const { result } = renderHook(() => useRuleTest())
  await act(() => result.current.testRule('r1'))
}

beforeEach(() => {
  vi.clearAllMocks()
  request.mockReset()
})

describe('useRuleTest', () => {
  it('says how many match out of how many were looked at', async () => {
    request.mockResolvedValue(answer(36, 2536, 2536, true))
    await run()
    expect(toast.success).toHaveBeenCalledWith('Matches 36 of 2,536 findings')
  })

  it('says "at least" when the test stopped early', async () => {
    request.mockResolvedValue(answer(36, 50000, 120000, false))
    await run()
    expect(toast.info).toHaveBeenCalledWith('Matches at least 36 of the 50,000 newest findings')
    expect(toast.success).not.toHaveBeenCalled()
  })

  it('says there is nothing to test on', async () => {
    request.mockResolvedValue(answer(0, 0, 0, true))
    await run()
    expect(toast.info).toHaveBeenCalledWith('There are no findings to test on')
  })

  it('a failed test is an error that can be tried again', async () => {
    request.mockRejectedValueOnce(new Error('boom')).mockResolvedValue(answer(1, 2, 2, true))
    await run()
    expect(toast.success).not.toHaveBeenCalled()
    const options = vi.mocked(toast.error).mock.calls[0][1] as unknown as {
      action: { label: string; onClick: () => void }
    }
    expect(options.action.label).toBe('Retry')
    await act(async () => options.action.onClick())
    expect(request).toHaveBeenCalledTimes(2)
    expect(toast.success).toHaveBeenCalledWith('Matches 1 of 2 findings')
  })
})
