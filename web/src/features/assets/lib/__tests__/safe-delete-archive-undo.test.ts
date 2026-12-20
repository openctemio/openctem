/**
 * Archive after a refused delete: the toast says what was archived and
 * offers Undo, which restores the archived assets and refreshes the list.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), del: vi.fn() }))
vi.mock('@/lib/api/client', () => api)
const toast = vi.hoisted(() => ({ success: vi.fn(), warning: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast }))

const { archiveAndReport } = await import('../safe-delete')

const asset = (id: string, status: string) => ({
  id,
  name: `n${id}`,
  asset_type: 'service',
  status,
})

/** Clicks the Undo action of the last success toast and waits for it to settle. */
async function clickUndo() {
  const opts = toast.success.mock.calls.at(-1)?.[1] as { action: { onClick: () => void } }
  opts.action.onClick()
  await vi.waitFor(() => expect(toast.success).toHaveBeenCalledTimes(2))
}

describe('archiveAndReport', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    api.post.mockImplementation((url: string) =>
      Promise.resolve(
        asset(url.split('/').at(-2) ?? '', url.endsWith('/archive') ? 'archived' : 'active')
      )
    )
  })

  it('archives, keeps findings, and offers Undo that restores and refreshes', async () => {
    const onChanged = vi.fn()
    const res = await archiveAndReport(['a1', 'a2'], onChanged)

    expect(res.archived).toEqual(['a1', 'a2'])
    expect(api.post).toHaveBeenCalledWith(expect.stringMatching(/\/assets\/a1\/archive$/), {})
    expect(api.post).toHaveBeenCalledWith(expect.stringMatching(/\/assets\/a2\/archive$/), {})
    expect(onChanged).toHaveBeenCalledTimes(1)
    const [message, opts] = toast.success.mock.calls[0]
    expect(message).toMatch(/Archived 2 assets/)
    expect(opts.action.label).toBe('Undo')

    await clickUndo()
    expect(api.post).toHaveBeenCalledWith(expect.stringMatching(/\/assets\/a1\/activate$/), {})
    expect(api.post).toHaveBeenCalledWith(expect.stringMatching(/\/assets\/a2\/activate$/), {})
    expect(toast.success.mock.calls[1][0]).toBe('Restored')
    expect(onChanged).toHaveBeenCalledTimes(2)
  })

  it('restores only the assets it archived', async () => {
    api.post.mockImplementation((url: string) =>
      url.includes('/b2/')
        ? Promise.reject(new Error('nope'))
        : Promise.resolve(asset('x', 'archived'))
    )
    const res = await archiveAndReport(['b1', 'b2'])
    expect(res).toEqual({ archived: ['b1'], failed: ['b2'] })
    expect(toast.error).toHaveBeenCalledTimes(1)

    await clickUndo()
    const restored = api.post.mock.calls
      .map(([u]) => u as string)
      .filter((u) => u.endsWith('/activate'))
    expect(restored).toHaveLength(1)
    expect(restored[0]).toMatch(/\/assets\/b1\/activate$/)
  })

  it('says so when Undo cannot restore', async () => {
    await archiveAndReport(['c1'])
    api.post.mockRejectedValue(new Error('down'))
    const opts = toast.success.mock.calls[0][1] as { action: { onClick: () => void } }
    opts.action.onClick()
    await vi.waitFor(() => expect(toast.error).toHaveBeenCalledTimes(1))
  })
})
