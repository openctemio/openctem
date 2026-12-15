import { beforeEach, describe, expect, it, vi } from 'vitest'

type Matcher = (key: unknown) => boolean
const mutate = vi.fn<(m: Matcher, data: undefined, opts: { revalidate: boolean }) => Promise<void>>(
  async () => undefined
)
vi.mock('@/lib/swr-mutate', () => ({ mutate: (...a: Parameters<typeof mutate>) => mutate(...a) }))

import { invalidateAssetGroupsCacheAfterDelete, isAssetGroupKey } from '../use-asset-groups-api'

const KEYS = [
  '/api/v1/asset-groups?page=1',
  '/api/v1/asset-groups/stats',
  '/api/v1/asset-groups/g1',
  '/api/v1/asset-groups/g1/assets?page=1',
  '/api/v1/asset-groups/g1?include=stats',
  '/api/v1/asset-groups/g10',
  '/api/v1/assets?page=1',
]

describe('asset group cache after a delete', () => {
  beforeEach(() => mutate.mockClear())

  it('tells the deleted group’s own keys from lists and from other groups', () => {
    expect(KEYS.filter((k) => isAssetGroupKey(k, 'g1'))).toEqual([
      '/api/v1/asset-groups/g1',
      '/api/v1/asset-groups/g1/assets?page=1',
      '/api/v1/asset-groups/g1?include=stats',
    ])
    // No id (a hook mounted before a group is picked) matches nothing.
    expect(KEYS.filter((k) => isAssetGroupKey(k, ''))).toEqual([])
  })

  it('never asks for the deleted group again, and reads every other group key again', async () => {
    await invalidateAssetGroupsCacheAfterDelete('g1')
    expect(mutate).toHaveBeenCalledTimes(2)
    const [dropped, , droppedOpts] = mutate.mock.calls[0]
    const [reread, , rereadOpts] = mutate.mock.calls[1]
    // The deleted group's reads are emptied without a request: each request
    // would answer "not found" in an error toast of its own.
    expect(droppedOpts).toEqual({ revalidate: false })
    expect(KEYS.filter((k) => dropped(k))).toEqual([
      '/api/v1/asset-groups/g1',
      '/api/v1/asset-groups/g1/assets?page=1',
      '/api/v1/asset-groups/g1?include=stats',
    ])
    expect(rereadOpts).toEqual({ revalidate: true })
    expect(KEYS.filter((k) => reread(k))).toEqual([
      '/api/v1/asset-groups?page=1',
      '/api/v1/asset-groups/stats',
      '/api/v1/asset-groups/g10',
    ])
  })
})
