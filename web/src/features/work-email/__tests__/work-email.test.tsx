import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'

import { WorkEmailBanner, WorkEmailSection } from '..'

const api = vi.hoisted(() => ({ get: vi.fn(), put: vi.fn() }))
const who = vi.hoisted(() => ({ admin: true, write: true }))
vi.mock('@/lib/api/client', async (orig) => ({ ...(await orig<object>()), ...api }))
vi.mock('@/lib/permissions/hooks', () => ({
  usePermissions: () => ({ can: () => who.write, isAtLeast: () => who.admin }),
}))
vi.mock('@/context/bootstrap-provider', () => ({ useBootstrapPending: () => false }))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't1' } }) }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const show = (ui: React.ReactNode) =>
  render(<SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{ui}</SWRConfig>)
const URL = '/api/v1/organization/settings/work-email'

beforeEach(() => {
  api.get.mockReset().mockResolvedValue({ enabled: false, notice: true })
  api.put.mockReset().mockResolvedValue({ enabled: true, notice: false })
  who.admin = who.write = true
})

describe('personal email: the notice after an upgrade', () => {
  it('turns it on with its button and goes away', async () => {
    show(<WorkEmailBanner />)
    await userEvent.click(await screen.findByRole('button', { name: 'Turn on' }))
    expect(api.put).toHaveBeenCalledWith(URL, { enabled: true })
    await waitFor(() => expect(screen.queryByTestId('work-email-banner')).toBeNull())
  })

  it('is dismissed without turning anything on', async () => {
    api.put.mockResolvedValue({ enabled: false, notice: false })
    show(<WorkEmailBanner />)
    await userEvent.click(await screen.findByRole('button', { name: 'Not now' }))
    expect(api.put).toHaveBeenCalledWith(URL, { dismiss_notice: true })
    await waitFor(() => expect(screen.queryByTestId('work-email-banner')).toBeNull())
  })

  it('is not asked for by someone who may not decide', async () => {
    who.admin = false
    show(<WorkEmailBanner />)
    await new Promise((r) => setTimeout(r, 20))
    expect(api.get).not.toHaveBeenCalled()
  })

  it('is absent once decided', async () => {
    api.get.mockResolvedValue({ enabled: false, notice: false })
    show(<WorkEmailBanner />)
    await waitFor(() => expect(api.get).toHaveBeenCalled())
    expect(screen.queryByTestId('work-email-banner')).toBeNull()
  })
})

describe('personal email: the organization switch', () => {
  it('saves at once and shows the new state', async () => {
    show(<WorkEmailSection />)
    const sw = await screen.findByRole('switch', { name: 'Personal email' })
    expect(sw).not.toBeChecked()
    await userEvent.click(sw)
    expect(api.put).toHaveBeenCalledWith(URL, { enabled: true })
    await waitFor(() => expect(sw).toBeChecked())
  })

  it('stays as it was when saving fails', async () => {
    api.put.mockRejectedValue(new Error('no'))
    show(<WorkEmailSection />)
    const sw = await screen.findByRole('switch', { name: 'Personal email' })
    await userEvent.click(sw)
    await waitFor(() => expect(api.put).toHaveBeenCalled())
    expect(sw).not.toBeChecked()
  })
})
