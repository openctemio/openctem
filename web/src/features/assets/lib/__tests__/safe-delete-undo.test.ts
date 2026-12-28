/**
 * Delete offers Undo, which restores the assets with what they were linked to
 * and says when something did not come back.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), del: vi.fn() }))
vi.mock('@/lib/api/client', () => api)
const toast = vi.hoisted(() => ({ success: vi.fn(), warning: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast }))

const { deleteAssetSafely, reportBulkDelete } = await import('../safe-delete')

function undo() {
  const opts = toast.success.mock.calls[0][1] as { action: { label: string; onClick: () => void } }
  expect(opts.action.label).toBe('Undo')
  opts.action.onClick()
}

describe('undo of a delete', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    api.del.mockResolvedValue(undefined)
    api.post.mockImplementation((_url: string, body: { asset_ids: string[] }) =>
      Promise.resolve({
        restored: body.asset_ids.map((id) => ({ id, name: id, left_out: 0 })),
        failed: [],
      })
    )
  })

  it('restores one deleted asset and refreshes', async () => {
    const onChanged = vi.fn()
    expect(await deleteAssetSafely('a1', 'web', onChanged)).toBe('deleted')
    expect(toast.success.mock.calls[0][0]).toBe('web deleted')
    undo()
    await vi.waitFor(() => expect(onChanged).toHaveBeenCalledTimes(2))
    expect(api.post).toHaveBeenCalledWith(expect.stringMatching(/\/assets\/bulk\/reactivate$/), {
      asset_ids: ['a1'],
    })
    expect(toast.success.mock.calls[1][0]).toBe('Restored')
  })

  it('restores only the deleted ones of a bulk delete, 100 at a time', async () => {
    const deleted = Array.from({ length: 120 }, (_, i) => `d${i}`)
    reportBulkDelete({ deleted, refused: ['r1'], failed: [] })
    undo()
    await vi.waitFor(() => expect(toast.success).toHaveBeenCalledTimes(2))
    const sent = api.post.mock.calls.map(([, b]) => (b as { asset_ids: string[] }).asset_ids)
    expect(sent.map((s) => s.length)).toEqual([100, 20])
    expect(sent.flat()).toEqual(deleted)
  })

  it('says how many links did not come back', async () => {
    api.post.mockResolvedValue({ restored: [{ id: 'a1', name: 'web', left_out: 2 }], failed: [] })
    await deleteAssetSafely('a1', 'web')
    undo()
    await vi.waitFor(() => expect(toast.success).toHaveBeenCalledTimes(2))
    expect(toast.success.mock.calls[1][0]).toMatch(/left out: 2/)
  })

  it('says why an asset did not come back', async () => {
    api.post.mockResolvedValue({ restored: [], failed: [{ id: 'a1', reason: 'name_in_use' }] })
    await deleteAssetSafely('a1', 'web')
    undo()
    await vi.waitFor(() => expect(toast.error).toHaveBeenCalledTimes(1))
    expect(toast.error.mock.calls[0][0]).toMatch(/another asset has this name/)
    expect(toast.success).toHaveBeenCalledTimes(1)
  })
})
