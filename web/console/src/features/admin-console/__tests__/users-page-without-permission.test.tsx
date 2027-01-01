/**
 * The users page of a session that may not read accounts asks the API for
 * nothing: a request that can only be refused is not sent.
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/users',
  useSearchParams: () => new URLSearchParams(),
}))
const admin = vi.hoisted(() => ({ id: '1', email: 'a@example.com', name: 'A', role: 'readonly' }))
vi.mock('../components/admin-console-shell', () => ({
  useAdmin: () => admin,
  useAdminOrNull: () => admin,
}))

import AdminUsersPage from '../../../app/(console)/users/page'

describe('users page without the permission', () => {
  it('sends no request', async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response('{}', { status: 403 }))
    globalThis.fetch = fetchMock as unknown as typeof fetch
    render(<AdminUsersPage />)
    await new Promise((r) => setTimeout(r, 50))
    expect(screen.queryByRole('table')).toBeNull()
    expect(fetchMock).not.toHaveBeenCalled()
  })
})
