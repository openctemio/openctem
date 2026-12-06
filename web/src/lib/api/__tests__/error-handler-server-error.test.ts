import { beforeEach, describe, expect, it, vi } from 'vitest'

const toastError = vi.fn()
vi.mock('sonner', () => ({ toast: { error: (...a: unknown[]) => toastError(...a) } }))
vi.mock('@/lib/logger', () => ({
  devLog: { log: vi.fn(), warn: vi.fn(), error: vi.fn() },
}))

import { ApiClientError, handleApiError, SERVER_ERROR_TOAST_ID } from '../error-handler'

// A page whose list read returned 500 stacked one "Server error" toast per
// failed read and per SWR retry, over the page's own error panel. Every
// server failure now shares one toast id, so the newest replaces the last.
describe('handleApiError on a server error', () => {
  beforeEach(() => toastError.mockReset())

  it('uses one toast id for every server failure', () => {
    for (const status of [500, 502, 503, 500]) {
      handleApiError(new ApiClientError('internal', 'INTERNAL_ERROR', status))
    }
    expect(toastError).toHaveBeenCalledTimes(4)
    const ids = new Set(toastError.mock.calls.map((c) => (c[1] as { id?: string })?.id))
    expect([...ids]).toEqual([SERVER_ERROR_TOAST_ID])
  })

  it('keeps separate toasts for other errors', () => {
    handleApiError(new ApiClientError('Not found', 'NOT_FOUND', 404))
    expect((toastError.mock.calls[0][1] as { id?: string })?.id).toBeUndefined()
  })
})
