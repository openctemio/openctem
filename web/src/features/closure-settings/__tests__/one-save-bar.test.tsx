/**
 * Settings > Finding lifecycle: one Save for the closing mode and the retests
 * (server/docs/specs/settings-one-save-bar.md).
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'

const client = vi.hoisted(() => ({ get: vi.fn(), put: vi.fn(), del: vi.fn() }))
vi.mock('@/lib/api/client', () => client)
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => true, isAdmin: () => true, isOwner: () => true }),
}))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't1' } }) }))
vi.mock('@/features/organization/api/use-tenant-settings', () => ({
  useTenantSettings: () => ({ settings: undefined, mutate: vi.fn() }),
}))

import { SettingsSaveScope } from '@/features/shared'
import { ClosingModeSection } from '../components/closing-mode-section'
import { RetestSettingsSection } from '../components/retest-settings-section'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const CLOSURE = '/api/v1/organization/settings/closure'
const RETEST = '/api/v1/organization/settings/retest'

describe('Finding lifecycle settings', () => {
  let stored: Record<string, object>
  beforeEach(() => {
    vi.clearAllMocks()
    stored = {
      [CLOSURE]: { mode: 'auto', critical_auto_close: false },
      [RETEST]: { auto_enabled: false },
    }
    client.get.mockImplementation(async (url: string) => {
      await new Promise((done) => setTimeout(done, 20))
      return stored[url]
    })
    client.put.mockImplementation(async (url: string, body: object) => (stored[url] = body))
  })

  const changeBoth = async () => {
    render(
      <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
        <SettingsSaveScope>
          <ClosingModeSection />
          <RetestSettingsSection />
        </SettingsSaveScope>
      </SWRConfig>
    )
    await userEvent.click(await screen.findByLabelText('Review first'))
    await userEvent.click(await screen.findByLabelText('Retest automatically'))
    await userEvent.click(screen.getByRole('button', { name: /save changes/i }))
  }
  const sent = () => client.put.mock.calls.map(([url]) => url)

  it('stores both, one after the other, and the bar goes', async () => {
    await changeBoth()
    await waitFor(() => expect(sent()).toEqual([CLOSURE, RETEST]))
    await waitFor(() =>
      expect(screen.queryByRole('region', { name: 'Unsaved changes' })).toBeNull()
    )
    expect(screen.getByLabelText('Review first')).toBeChecked()
    expect(screen.getByLabelText('Retest automatically')).toBeChecked()
  })

  it('does not send the retests when the closing mode was refused', async () => {
    client.put.mockRejectedValue(new Error('no'))
    await changeBoth()
    await waitFor(() => expect(screen.getByRole('button', { name: /save changes/i })).toBeEnabled())
    expect(sent()).toEqual([CLOSURE])
    expect(screen.getByLabelText('Review first')).toBeChecked()
    expect(screen.getByLabelText('Retest automatically')).toBeChecked()
  })
})
