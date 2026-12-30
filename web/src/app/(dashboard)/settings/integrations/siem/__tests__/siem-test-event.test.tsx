/**
 * The API answers a test event with 200 also when Splunk was not reached; the
 * answer then says success: false and why. The page read the status alone and
 * said "delivered".
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { toast } from 'sonner'

const h = vi.hoisted(() => ({
  fetch: vi.fn(),
  list: {
    data: {
      data: [
        {
          id: 'hec-1',
          name: 'Main Splunk',
          provider: 'splunk',
          category: 'notification',
          status: 'connected',
          auth_type: 'token',
          metadata: { hec_url: 'https://splunk.example.com:8088' },
        },
      ],
    },
    error: undefined,
    isLoading: false,
    mutate: () => Promise.resolve(),
  },
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('next/navigation', () => ({
  usePathname: () => '/settings/integrations/siem',
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), back: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
}))
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  csrfFetch: (...args: unknown[]) => h.fetch(...args),
}))
vi.mock('@/features/integrations', () => ({
  useNotificationIntegrationsApi: () => h.list,
  useCreateNotificationIntegrationApi: () => ({ trigger: vi.fn(), isMutating: false }),
  invalidateNotificationIntegrationsCache: vi.fn(),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<object>()),
  Can: ({ children }: { children: React.ReactNode }) => children,
  usePermissions: () => ({
    can: () => true,
    permissions: ['integrations:manage'],
    isLoading: false,
    tenantRole: 'owner',
  }),
  useHasPermission: () => true,
}))

import SIEMIntegrationPage from '../page'

async function sendTest(status: number, body: unknown) {
  h.fetch.mockResolvedValue(new Response(JSON.stringify(body), { status }))
  render(<SIEMIntegrationPage />)
  await userEvent.click(screen.getByRole('button', { name: /^Actions for Main Splunk/ }))
  await userEvent.click(await screen.findByRole('menuitem', { name: 'Send test event' }))
  await waitFor(() => expect(h.fetch).toHaveBeenCalledTimes(1))
}

beforeEach(() => vi.clearAllMocks())

describe('sending a test event to Splunk', () => {
  it('shows the reason, not "delivered", when Splunk was not reached', async () => {
    await sendTest(200, { success: false, error: 'The server refused the connection.' })
    await waitFor(() =>
      expect(toast.error).toHaveBeenCalledWith('The server refused the connection.')
    )
    expect(toast.success).not.toHaveBeenCalled()
  })

  it('is an error when the answer does not say it arrived', async () => {
    await sendTest(200, {})
    await waitFor(() => expect(toast.error).toHaveBeenCalledWith('Test notification failed'))
    expect(toast.success).not.toHaveBeenCalled()
  })

  it('says "delivered" when it was', async () => {
    await sendTest(200, { success: true })
    await waitFor(() =>
      expect(toast.success).toHaveBeenCalledWith('Test event delivered to Splunk')
    )
    expect(toast.error).not.toHaveBeenCalled()
  })
})
