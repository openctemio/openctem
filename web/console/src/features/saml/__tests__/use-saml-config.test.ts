/**
 * useSamlConfig (admin console, per organization): a 404 from the API means
 * "not configured yet" and must resolve to null (no thrown error / toast),
 * while other errors propagate. Requests are scoped to the organization.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest'
import { renderHook, waitFor } from '@testing-library/react'
import { SWRConfig } from 'swr'
import type { PropsWithChildren } from 'react'
import { createElement } from 'react'

const mockFetch = vi.fn()
vi.mock('@console/lib/admin-api/client', async () => {
  const actual = await vi.importActual<typeof import('@console/lib/admin-api/client')>(
    '@console/lib/admin-api/client'
  )
  return { ...actual, adminFetch: (p: string, init?: unknown) => mockFetch(p, init) }
})

import { AdminApiError } from '@console/lib/admin-api/client'
import { useSamlConfig } from '../api/use-saml-config'

function wrapper({ children }: PropsWithChildren) {
  // Disable dedupe/cache across tests.
  return createElement(
    SWRConfig,
    { value: { provider: () => new Map(), dedupingInterval: 0 } },
    children
  )
}

describe('useSamlConfig', () => {
  beforeEach(() => vi.clearAllMocks())

  it('does not ask for a connection that cannot exist yet', async () => {
    mockFetch.mockResolvedValueOnce({ has_address: false })
    const { result } = renderHook(() => useSamlConfig('t1'), { wrapper })
    await waitFor(() => expect(result.current.data).toBeNull())
    expect(mockFetch).not.toHaveBeenCalledWith('/tenants/t1/sso/saml', undefined)
  })

  it('resolves to null on 404 (not configured)', async () => {
    mockFetch.mockResolvedValueOnce({ has_address: true })
    mockFetch.mockRejectedValueOnce(new AdminApiError('not found', 404))
    const { result } = renderHook(() => useSamlConfig('t1'), { wrapper })
    await waitFor(() => expect(result.current.isLoading).toBe(false))
    expect(result.current.data).toBeNull()
    expect(result.current.error).toBeUndefined()
  })

  it('returns the config and scopes the request to the organization', async () => {
    mockFetch.mockRejectedValueOnce(new AdminApiError('APP_URL not set', 409))
    mockFetch.mockResolvedValueOnce({
      idp_entity_id: 'e',
      idp_sso_url: 's',
      idp_certificate: 'c',
      allowed_domains: [],
      default_role: 'member',
      auto_provision: true,
      enabled: true,
    })
    const { result } = renderHook(() => useSamlConfig('t1'), { wrapper })
    await waitFor(() => expect(result.current.data).not.toBeUndefined())
    expect(result.current.data?.enabled).toBe(true)
    expect(mockFetch).toHaveBeenCalledWith('/tenants/t1/sso/saml', undefined)
  })

  it('propagates non-404 errors', async () => {
    mockFetch.mockResolvedValueOnce({ has_address: true })
    mockFetch.mockRejectedValueOnce(new AdminApiError('boom', 500))
    const { result } = renderHook(() => useSamlConfig('t1'), { wrapper })
    await waitFor(() => expect(result.current.error).toBeDefined())
  })

  it('does not fetch without an organization', () => {
    renderHook(() => useSamlConfig(null), { wrapper })
    expect(mockFetch).not.toHaveBeenCalled()
  })
})
