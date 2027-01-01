/**
 * Settings › Leaked credentials, "Keys found in source code": one switch, off
 * by default. Turning it on asks first (cancel sends nothing), turning it off
 * saves at once, anyone but the owner only reads it, and a server that forbids
 * the check shows it off and says so.
 */
import { describe, expect, it, vi, beforeEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { I18nProvider } from '@/context/i18n-provider'

const update = vi.fn()
const mutate = vi.fn()
let canEdit = true
let security: Record<string, unknown> = {}
const current = { settings: {} as object }

vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't1' } }) }))
vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  useCanMutate: () => canEdit,
}))
vi.mock('@/features/organization/api/use-tenant-settings', () => ({
  useTenantSettings: () => ({
    settings: current.settings,
    isLoading: false,
    isError: false,
    mutate,
  }),
  useUpdateSecuritySettings: () => ({ updateSecuritySettings: update, isUpdating: false }),
}))
vi.mock('@/features/organization/components/last-changed', () => ({ LastChanged: () => null }))

import { KeyCheckSettings } from '../key-check-settings'

function open(locale: 'en' | 'vi' = 'en') {
  current.settings = { general: {}, branding: {}, security, etags: {} }
  return render(
    <I18nProvider locale={locale}>
      <KeyCheckSettings />
    </I18nProvider>
  )
}

const LABEL = 'Check if keys work'
const toggle = () => screen.getByRole('switch', { name: LABEL })

describe('Settings › Leaked credentials › Keys found in source code', () => {
  beforeEach(() => {
    update.mockReset()
    update.mockResolvedValue(undefined)
    mutate.mockReset()
    canEdit = true
    security = {}
  })

  it('is off until someone turns it on, and says the key does not come to OpenCTEM', () => {
    open()
    expect(screen.getByRole('heading', { name: 'Keys found in source code' })).toBeVisible()
    expect(toggle()).not.toBeChecked()
    expect(toggle()).toBeEnabled()
    expect(screen.getByText(/the key never reaches OpenCTEM/)).toBeVisible()
  })

  it('asks before turning on, and cancelling sends nothing', async () => {
    const user = userEvent.setup()
    open()
    await user.click(toggle())
    const dialog = screen.getByRole('alertdialog')
    expect(within(dialog).getByText(/raise an alarm/)).toBeVisible()
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    expect(update).not.toHaveBeenCalled()
    expect(toggle()).not.toBeChecked()
  })

  it('saves after the confirmation', async () => {
    const user = userEvent.setup()
    open()
    await user.click(toggle())
    await user.click(
      within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Turn on' })
    )
    expect(update).toHaveBeenCalledWith({ check_leaked_keys: true })
  })

  it('turns off at once', async () => {
    security = { check_leaked_keys: true }
    const user = userEvent.setup()
    open()
    expect(toggle()).toBeChecked()
    await user.click(toggle())
    expect(screen.queryByRole('alertdialog')).toBeNull()
    expect(update).toHaveBeenCalledWith({ check_leaked_keys: false })
  })

  it('is read only for anyone but the owner, and says who can change it', () => {
    canEdit = false
    security = { check_leaked_keys: true }
    open()
    expect(toggle()).toBeChecked()
    expect(toggle()).toBeDisabled()
    expect(screen.getByText(/Only the organization owner can change this/)).toBeVisible()
  })

  it('shows off and why when the server forbids it, even if it was stored on', () => {
    security = { check_leaked_keys: true, leaked_key_check_forbidden: true }
    open()
    expect(toggle()).not.toBeChecked()
    expect(toggle()).toBeDisabled()
    expect(screen.getByText(/Turned off by the server administrator/)).toBeVisible()
  })

  it('speaks Vietnamese', () => {
    security = { leaked_key_check_forbidden: true }
    open('vi')
    expect(screen.getByRole('switch', { name: 'Kiểm khóa còn dùng được không' })).toBeDisabled()
    expect(screen.getByText(/Quản trị máy chủ đã tắt/)).toBeVisible()
  })
})
