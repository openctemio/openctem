import { expect, it, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const channels = Array.from({ length: 30 }, (_, i) => ({
  name: `pack-${String(i + 1).padStart(2, '0')}`,
  channel: 'stable',
  version: '1.0.0',
}))

vi.mock('@/hooks/use-list-params', () => ({
  useListParams: () => ({
    q: '',
    filters: {},
    page: 1,
    perPage: 25,
    pagination: { pageIndex: 0, pageSize: 25 },
    setPagination: vi.fn(),
    setSearch: vi.fn(),
    setFilter: vi.fn(),
  }),
}))
vi.mock('../components/admin-console-shell', () => ({
  useAdmin: () => ({ role: 'readonly', permissions: ['platform.console.read'] }),
  useAdminOrNull: () => ({ role: 'readonly', permissions: ['platform.console.read'] }),
}))
vi.mock('../api/use-content-packs', async (orig) => {
  const answer = (data: unknown) => () => ({ data, isLoading: false, mutate: vi.fn() })
  return {
    ...(await orig<typeof import('../api/use-content-packs')>()),
    useContentPacks: answer({ data: [], total: 0 }),
    useContentChannels: answer({ data: channels }),
    useContentSigningKey: answer(undefined),
  }
})

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const { default: ContentPacksPage } =
  await import('@console/app/(console)/system/content-packs/page')

it('every channel can be reached when there are more than one page of them', async () => {
  const user = userEvent.setup()
  render(<ContentPacksPage />)
  const table = screen.getByRole('table', { name: 'Channels' })
  expect(within(table).getByText('pack-01')).toBeInTheDocument()
  expect(within(table).queryByText('pack-30')).toBeNull()
  await user.click(screen.getByRole('button', { name: /next page/i }))
  expect(within(table).getByText('pack-30')).toBeInTheDocument()
})
