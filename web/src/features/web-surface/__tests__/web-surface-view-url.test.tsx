import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { EndpointFilters } from '../lib/web-surface-url'

const state = vi.hoisted(() => ({
  endpointCalls: [] as { f: EndpointFilters; enabled: boolean }[],
}))

const list = { rows: [], total: 0, error: undefined, isLoading: false, mutate: vi.fn() }
vi.mock('../api/use-web-surface', () => ({
  useWebEndpointStats: () => ({ data: undefined, isLoading: false }),
  useWebPathCatalog: () => ({ data: { entries: [] } }),
  useWebOrigins: () => list,
  useWebEndpoints: (f: EndpointFilters, _p: unknown, enabled: boolean) => {
    state.endpointCalls.push({ f, enabled })
    return list
  },
  useWebPathPatterns: () => list,
  useWebEndpointEvents: () => list,
}))
vi.mock('../components/endpoint-sheet', () => ({ EndpointSheet: () => null }))
vi.mock('@/features/attack-surface', () => ({ AttackSurfaceSectionTabs: () => null }))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  useHasPermission: () => true,
}))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

import { WebSurfaceView } from '../components/web-surface-view'

const last = () => state.endpointCalls[state.endpointCalls.length - 1]

describe('Web surface: tab, search and path filter live in the URL', () => {
  beforeEach(() => {
    state.endpointCalls = []
  })

  it('opens a shared link on the same path across every site, named in a removable chip', async () => {
    window.history.replaceState(
      {},
      '',
      '/attack-surface/web?tab=endpoints&path_hash=abc&path=%2Factuator%2Fhealth'
    )
    render(<WebSurfaceView />)
    expect(last()).toMatchObject({ enabled: true, f: { pathHash: 'abc' } })
    const chip = screen.getByTestId('web-chip-path')
    expect(chip).toHaveTextContent('Path: /actuator/health')
    await userEvent.click(screen.getByRole('button', { name: 'Clear path filter' }))
    await waitFor(() => expect(window.location.search).toBe('?tab=endpoints'))
    expect(last().f.pathHash).toBeUndefined()
  })

  it('reads the search from the URL and writes it back', async () => {
    window.history.replaceState({}, '', '/attack-surface/web?tab=endpoints&q=%2Factuator%2Fhealth')
    render(<WebSurfaceView />)
    const box = screen.getByRole('searchbox')
    expect(box).toHaveValue('/actuator/health')
    await userEvent.clear(box)
    await userEvent.type(box, '/env')
    await waitFor(() => expect(new URLSearchParams(window.location.search).get('q')).toBe('/env'))
    expect(new URLSearchParams(window.location.search).get('tab')).toBe('endpoints')
  })
})
