import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

import Page from '@console/app/(console)/system/content-packs/page'

const read = (over: object) => ({
  data: undefined,
  error: undefined,
  isLoading: false,
  isValidating: false,
  mutate: vi.fn(),
  ...over,
})

vi.mock('next/navigation', () => ({
  usePathname: () => '/system/content-packs',
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('../components/admin-console-shell', () => ({ useAdmin: () => ({ role: 'readonly' }) }))
vi.mock('../api/use-content-packs', async (orig) => ({
  ...(await orig<typeof import('../api/use-content-packs')>()),
  useContentPacks: () => read({ data: { data: [], total: 0 } }),
  useContentChannels: () => read({ error: new Error('boom') }),
  useContentSigningKey: () => read({}),
}))

describe('content packs page', () => {
  it('does not say that no channel exists when the channels could not be read', async () => {
    render(<Page />)
    expect(await screen.findByText(/load the channels/)).toBeInTheDocument()
    expect(screen.queryByText(/No channel points at a pack yet/)).not.toBeInTheDocument()
  })
})
