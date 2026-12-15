import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ReactNode } from 'react'

import NotificationsPage from '../page'

const filters = vi.hoisted(() => ({ severity: 'all', read: 'all' }))
const markAllRead = vi.hoisted(() => vi.fn())

vi.mock('@/hooks/use-list-params', () => ({
  useListParams: () => ({ page: 1, setPage: vi.fn(), filters, setFilter: vi.fn() }),
}))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: ReactNode }) => <main>{children}</main>,
}))
vi.mock('@/context/websocket-provider', () => ({ useWebSocket: () => ({ isConnected: true }) }))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't1' } }) }))
vi.mock('@/hooks/use-display-user', () => ({ useDisplayUser: () => ({ id: 'u1' }) }))
vi.mock('@/hooks/use-websocket', () => ({ useUserNotificationChannel: vi.fn() }))
vi.mock('@/features/notifications/api/use-notification-api', () => ({
  useNotificationsApi: () => ({
    data: { data: [], total: 0, total_pages: 0 },
    isLoading: false,
    error: undefined,
    mutate: vi.fn(),
  }),
  useUnreadCountApi: () => ({ data: { count: 30 } }),
}))
vi.mock('@/features/notifications/api/use-mark-notifications', () => ({
  useMarkNotifications: () => ({ markRead: vi.fn(), markAllRead }),
}))

beforeEach(() => {
  filters.severity = 'all'
  filters.read = 'all'
  markAllRead.mockReset()
})

/**
 * "Mark all as read" under a filter marks what the filter shows, and the
 * button names it: it used to mark every notification whatever was filtered.
 */
describe('notifications page: mark as read under a filter', () => {
  it('with no filter marks everything', async () => {
    render(<NotificationsPage />)
    await userEvent.click(screen.getByRole('button', { name: 'Mark all as read' }))
    expect(markAllRead).toHaveBeenCalledWith(undefined)
  })

  it('under a severity filter the button names the severity and marks only it', async () => {
    filters.severity = 'critical'
    filters.read = 'unread'
    render(<NotificationsPage />)
    expect(screen.queryByRole('button', { name: 'Mark all as read' })).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Mark all Critical as read' }))
    expect(markAllRead).toHaveBeenCalledWith({ severity: 'critical' })
  })

  it('the unread filter alone shows every unread notification: the button marks all', async () => {
    filters.read = 'unread'
    render(<NotificationsPage />)
    await userEvent.click(screen.getByRole('button', { name: 'Mark all as read' }))
    expect(markAllRead).toHaveBeenCalledWith(undefined)
  })

  it('a list of read notifications offers nothing to mark', () => {
    filters.read = 'read'
    render(<NotificationsPage />)
    expect(screen.queryByRole('button', { name: /as read/ })).toBeNull()
  })
})
