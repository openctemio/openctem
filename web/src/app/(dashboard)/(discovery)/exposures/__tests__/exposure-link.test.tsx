/**
 * An exposure alert links to one exposure (`/exposures?exposure=<id>`): its
 * sheet opens over the list, also when the list does not hold it.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), refresh: vi.fn() }),
  usePathname: () => '/exposures',
  useSearchParams: () => new URLSearchParams(window.location.search),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1' } }),
}))
const toastError = vi.hoisted(() => vi.fn())
vi.mock('sonner', async (orig) => ({
  ...(await orig<typeof import('sonner')>()),
  toast: { error: toastError, success: vi.fn(), warning: vi.fn() },
}))

const one = vi.hoisted(() => ({
  asked: [] as (string | null)[],
  answer: { exposure: null as unknown, error: undefined as unknown },
}))
vi.mock('@/features/exposures/hooks', async (orig) => ({
  ...(await orig<typeof import('@/features/exposures/hooks')>()),
  useExposure: (_tenant: string | null, id: string | null) => {
    one.asked.push(id)
    return id
      ? { ...one.answer, isLoading: false, mutate: vi.fn() }
      : { exposure: null, error: undefined, isLoading: false, mutate: vi.fn() }
  },
  useExposures: () => ({
    exposures: [],
    total: 0,
    isLoading: false,
    error: undefined,
    mutate: vi.fn(),
  }),
  useExposureStats: () => ({ stats: undefined, isLoading: true, mutate: vi.fn() }),
  useExposureHistory: () => ({ history: [], isLoading: false, error: undefined, mutate: vi.fn() }),
}))

import { ApiClientError } from '@/lib/api/error-handler'
import ExposuresPage from '../page'

const ID = '11111111-2222-4333-8444-555555555555'

beforeEach(() => {
  toastError.mockReset()
  one.asked = []
  one.answer = { exposure: null, error: undefined }
  window.history.replaceState(null, '', `/exposures?exposure=${ID}`)
})

describe('/exposures?exposure=<id>', () => {
  it('opens the exposure of the link', async () => {
    one.answer.exposure = {
      id: ID,
      title: 'Admin page open to the internet',
      description: 'Port 8443 answers',
      severity: 'high',
      state: 'active',
      event_type: 'port_open',
      source: 'manual',
      details: {},
      first_seen_at: '2026-12-01T00:00:00Z',
      last_seen_at: '2026-12-02T00:00:00Z',
      created_at: '2026-12-01T00:00:00Z',
      updated_at: '2026-12-02T00:00:00Z',
    }
    render(<ExposuresPage />)
    expect(await screen.findByRole('dialog')).toHaveTextContent('Admin page open to the internet')
    expect(one.asked).toContain(ID)
  })

  it('says so when the exposure is gone or not for this person', async () => {
    one.answer.error = new ApiClientError('not found', 'NOT_FOUND', 404)
    render(<ExposuresPage />)
    await waitFor(() =>
      expect(toastError).toHaveBeenCalledWith(
        'This exposure no longer exists, or you do not have access to it.'
      )
    )
    await waitFor(() => expect(window.location.search).not.toContain('exposure='))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('asks nothing for a value that is no id', () => {
    window.history.replaceState(null, '', '/exposures?exposure=../../x')
    render(<ExposuresPage />)
    expect(one.asked.every((id) => id === null)).toBe(true)
  })
})
