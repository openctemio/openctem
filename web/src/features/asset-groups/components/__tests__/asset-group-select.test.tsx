/** The selector offers every group, not the first page of them. */
import { expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  get: async (url: string) => {
    const q = new URL(url, 'http://localhost').searchParams
    const page = Number(q.get('page') ?? 1)
    const size = Number(q.get('per_page') ?? 20)
    const all = Array.from({ length: 130 }, (_, i) => ({ id: `g${i + 1}`, name: `Group ${i + 1}` }))
    return { data: all.slice((page - 1) * size, page * size), total: 130, page, per_page: size }
  },
}))
vi.mock('@/context/tenant-provider', async (orig) => ({
  ...(await orig<typeof import('@/context/tenant-provider')>()),
  useTenant: () => ({ currentTenant: { id: 't1' } }),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => true }),
}))

import { AssetGroupSelect } from '../asset-group-select'

Element.prototype.scrollIntoView ??= () => {}

it('offers a group behind the first page', async () => {
  const user = userEvent.setup()
  render(<AssetGroupSelect value="" onValueChange={vi.fn()} />)
  await user.click(await screen.findByRole('combobox'))
  expect(await screen.findByRole('option', { name: 'Group 130' })).toBeInTheDocument()
})
