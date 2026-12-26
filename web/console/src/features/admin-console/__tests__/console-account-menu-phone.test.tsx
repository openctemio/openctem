import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, it, vi } from 'vitest'

import { ConsoleAccountMenu } from '../components/console-account-menu'
import type { AdminIdentity } from '../types'

vi.mock('@/components/ui/sidebar', () => ({
  useSidebar: () => ({ isMobile: true }),
  SidebarMenuButton: ({ tooltip: _tooltip, ...props }: Record<string, unknown>) => (
    <button type="button" {...props} />
  ),
}))
vi.mock('@/hooks/use-mobile', () => ({ useIsMobile: () => true }))
// The server is away: a file that loads on demand never arrives.
vi.mock('@/components/ui/action-menu', () => ({
  ActionMenu: ({ trigger }: { trigger: React.ReactNode }) => trigger,
}))

const admin = { id: 'a', email: 'root@example.test', name: 'Root' } as AdminIdentity

it('reaches Sign out on a phone without loading another file', async () => {
  const onSignOut = vi.fn()
  render(<ConsoleAccountMenu admin={admin} onSignOut={onSignOut} />)
  await userEvent.click(screen.getByRole('button', { name: 'Account menu for Root' }))
  expect(screen.getByRole('button', { name: /Language/ })).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Sign out' }))
  expect(onSignOut).toHaveBeenCalledTimes(1)
})
