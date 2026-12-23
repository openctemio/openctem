/** The projects offered are those of the connection a dialog is about. */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { renderHook, waitFor } from '@testing-library/react'
import { SWRConfig } from 'swr'
import type { ReactNode } from 'react'

const get = vi.hoisted(() => vi.fn())
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  get,
}))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't1' } }) }))

const { useJiraProjectsApi } = await import('../use-integrations-api')

const wrapper = ({ children }: { children: ReactNode }) => (
  <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{children}</SWRConfig>
)

beforeEach(() => get.mockReset().mockResolvedValue({ projects: [] }))

describe('useJiraProjectsApi', () => {
  it('reads the projects of the named connection', async () => {
    renderHook(() => useJiraProjectsApi(true, 'i2'), { wrapper })
    await waitFor(() => expect(get).toHaveBeenCalledWith('/api/v1/integrations/i2/jira/projects'))
    expect(get).toHaveBeenCalledTimes(1)
  })

  it('reads the default connection only when none is named', async () => {
    renderHook(() => useJiraProjectsApi(true), { wrapper })
    await waitFor(() => expect(get).toHaveBeenCalledWith('/api/v1/integrations/jira/projects'))
  })

  it('asks nothing while it is off', () => {
    renderHook(() => useJiraProjectsApi(false, 'i2'), { wrapper })
    expect(get).not.toHaveBeenCalled()
  })
})
