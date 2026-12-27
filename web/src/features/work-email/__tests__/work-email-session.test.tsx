/**
 * The personal email notice with the real session: it goes with the decision,
 * the next bootstrap does not bring it back, and it belongs to one
 * organization.
 */
import * as React from 'react'
import { act, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, it, vi } from 'vitest'

const api = vi.hoisted(() => ({ get: vi.fn(), put: vi.fn() }))
vi.mock('@/lib/api/client', async (orig) => ({ ...(await orig<object>()), ...api }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() } }))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ replace: vi.fn() }),
  usePathname: () => '/',
  useSearchParams: () => new URLSearchParams(),
}))
const tenant = vi.hoisted(() => ({
  epoch: 0,
  epochKeepsLocation: true,
  currentTenant: { id: 'org-a' },
}))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ ...tenant }) }))

import { TenantEpochBoundary } from '@/components/layout/tenant-epoch-boundary'
import { BootstrapProvider, useBootstrapContext } from '@/context/bootstrap-provider'

import { WorkEmailBanner } from '../components/work-email-banner'

const BOOTSTRAP = '/api/v1/me/bootstrap'
/** What the server knows: the organizations that still have to decide. */
let undecided: Set<string>
let refresh: () => Promise<void>

function Probe() {
  const { refresh: r } = useBootstrapContext()
  React.useEffect(() => {
    refresh = r
  })
  return null
}
// A new element per render: the mocked tenant is not a context of its own.
const shell = () => (
  <TenantEpochBoundary>
    <BootstrapProvider>
      <Probe />
      <WorkEmailBanner />
    </BootstrapProvider>
  </TenantEpochBoundary>
)
const reads = () => api.get.mock.calls.map(([url]) => url as string)

beforeEach(() => {
  undecided = new Set(['org-a'])
  tenant.epoch = 0
  tenant.currentTenant = { id: 'org-a' }
  api.get.mockReset().mockImplementation(async () => ({
    permissions: { list: [], version: 1 },
    ...(undecided.has(tenant.currentTenant.id) ? { work_email_notice: true } : {}),
  }))
  api.put.mockReset().mockImplementation(async (_: string, body: { enabled?: boolean }) => {
    undecided.delete(tenant.currentTenant.id)
    return { enabled: body.enabled === true, notice: false }
  })
})

it.each(['Turn on', 'Not now'])('%s: gone at once, and not back with a new session', async (b) => {
  render(shell())
  await userEvent.click(await screen.findByRole('button', { name: b }))
  await waitFor(() => expect(screen.queryByTestId('work-email-banner')).toBeNull())
  // Nothing was read again for it to go.
  expect(reads()).toEqual([BOOTSTRAP])

  await act(() => refresh())
  expect(reads()).toEqual([BOOTSTRAP, BOOTSTRAP])
  expect(screen.queryByTestId('work-email-banner')).toBeNull()
})

it('stays with its organization', async () => {
  const view = render(shell())
  await screen.findByTestId('work-email-banner')

  tenant.epoch = 1
  tenant.currentTenant = { id: 'org-b' }
  view.rerender(shell())
  // Not for a moment, not even while the other organization's session loads.
  expect(screen.queryByTestId('work-email-banner')).toBeNull()
  await waitFor(() => expect(reads()).toHaveLength(2))
  await act(async () => {})
  expect(screen.queryByTestId('work-email-banner')).toBeNull()

  tenant.epoch = 2
  tenant.currentTenant = { id: 'org-a' }
  view.rerender(shell())
  await screen.findByTestId('work-email-banner')
})
