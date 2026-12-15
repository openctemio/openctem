import { renderHook, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { SWRConfig } from 'swr'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const get = vi.fn(async () => ({ total: 3 }))
vi.mock('@/lib/api/client', () => ({
  get: (...a: unknown[]) => get(...(a as [])),
  post: vi.fn(),
  put: vi.fn(),
  del: vi.fn(),
}))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't1' } }) }))
vi.mock('@/lib/permissions', () => ({
  usePermissions: () => ({ can: () => true }),
  Permission: { AssetsRead: 'assets:read' },
}))

import { DEFAULT_ATTRIBUTION } from '../../lib/inventory-url'
import { useAssetStats } from '../use-assets'

describe('useAssetStats', () => {
  beforeEach(() => get.mockClear())

  it('one request serves the sidebar and the inventory when both ask for the default attribution', async () => {
    const wrapper = ({ children }: { children: ReactNode }) => (
      <SWRConfig value={{ provider: () => new Map() }}>{children}</SWRConfig>
    )
    renderHook(
      () => {
        useAssetStats({ attribution: DEFAULT_ATTRIBUTION })
        useAssetStats({ attribution: [...DEFAULT_ATTRIBUTION] })
      },
      { wrapper }
    )
    await waitFor(() => expect(get).toHaveBeenCalled())
    expect(get).toHaveBeenCalledTimes(1)
  })
})
