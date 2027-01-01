/**
 * Settings › General: the organization's language. Nobody chose the stored
 * default, so it reads "Not chosen" and is never sent with another change.
 */
import { forwardRef } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { I18nProvider } from '@/context/i18n-provider'

const updateTenant = vi.fn()
const updateGeneral = vi.fn()
const toastError = vi.fn()
const may = { update: true }
const current = { settings: {} as object }

vi.mock('sonner', () => ({ toast: { error: (m: string) => toastError(m), success: vi.fn() } }))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/settings/general',
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({
    currentTenant: { id: 't1', name: 'Example Org', slug: 'example-org' },
    updateCurrentTenant: vi.fn(),
    refreshTenants: vi.fn(),
  }),
}))
vi.mock('@/hooks/use-app-origin', () => ({ useAppHost: () => 'app.example.com' }))
vi.mock('@/hooks/use-url-param', () => ({ useUrlFilter: () => ['general', vi.fn()] }))
vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  useCanMutate: () => may.update,
  usePermissions: () => ({ isOwner: () => true, can: () => true }),
}))
vi.mock('@/features/organization/api/use-tenant-settings', () => ({
  useTenantSettings: () => ({
    settings: current.settings,
    isLoading: false,
    isError: false,
    mutate: vi.fn(),
  }),
  useUpdateTenant: () => ({ updateTenant, isUpdating: false }),
  useUpdateGeneralSettings: () => ({ updateGeneralSettings: updateGeneral, isUpdating: false }),
  useUpdateBrandingSettings: () => ({ updateBrandingSettings: vi.fn(), isUpdating: false }),
}))
vi.mock('@/features/organization/hooks/use-tenant-logo', () => ({
  useTenantLogo: () => ({ logoSrc: undefined, updateLogo: vi.fn() }),
}))
vi.mock('@/features/tenant/components/region-note', () => ({ OrganizationRegion: () => null }))
vi.mock('../dashboard-data-card', () => ({ DashboardDataCard: () => null }))
vi.mock('../delete-organization', () => ({ DeleteOrganizationItem: () => null }))
vi.mock('../storage-config-card', () => ({
  StorageConfigSection: forwardRef(function Storage() {
    return null
  }),
}))

import { GeneralSettings } from '../general-settings'

function open(general: object = {}, locale: 'en' | 'vi' = 'en') {
  current.settings = {
    general: { timezone: 'UTC', language: 'en', industry: '', website: '', ...general },
    branding: {},
  }
  return render(
    <I18nProvider locale={locale}>
      <GeneralSettings />
    </I18nProvider>
  )
}

const options = () => screen.getAllByRole('option').map((o) => o.textContent)

// jsdom has no layout: the open list scrolls its chosen option into view.
Element.prototype.scrollIntoView = vi.fn()

describe('Settings › General language', () => {
  beforeEach(() => {
    updateGeneral.mockReset()
    may.update = true
  })

  it('shows Not chosen for the stored default nobody picked, with the hint', () => {
    open()
    expect(screen.getByRole('combobox', { name: 'Language' })).toHaveTextContent('Not chosen')
    expect(
      screen.getByText('What AI writes here, and mail to people who have not chosen a language.')
    ).toBeInTheDocument()
  })

  it('saving something else sends no language', async () => {
    const user = userEvent.setup()
    open()
    await user.type(screen.getByLabelText('Website'), 'https://example.com')
    await user.click(screen.getByRole('button', { name: /save/i }))
    expect(updateGeneral).toHaveBeenCalledTimes(1)
    expect(updateGeneral.mock.calls[0][0]).not.toHaveProperty('language')
  })

  it('choosing English sends it', async () => {
    const user = userEvent.setup()
    open()
    await user.click(screen.getByRole('combobox', { name: 'Language' }))
    expect(options()).toEqual(['Not chosen', 'English', 'Tiếng Việt'])
    await user.click(screen.getByRole('option', { name: 'English' }))
    await user.click(screen.getByRole('button', { name: /save/i }))
    expect(updateGeneral.mock.calls[0][0]).toMatchObject({ language: 'en' })
  })

  it('a chosen language cannot go back to Not chosen', async () => {
    const user = userEvent.setup()
    open({ language: 'vi', write_language: 'vi' })
    const field = screen.getByRole('combobox', { name: 'Language' })
    expect(field).toHaveTextContent('Tiếng Việt')
    await user.click(field)
    expect(options()).toEqual(['English', 'Tiếng Việt'])
  })

  it('names a stored language that is not offered', async () => {
    const user = userEvent.setup()
    open({ language: 'ja', write_language: 'ja' })
    const field = screen.getByRole('combobox', { name: 'Language' })
    expect(field).toHaveTextContent('日本語')
    await user.click(field)
    expect(options()).toEqual(['English', 'Tiếng Việt', '日本語'])
  })

  it('someone who cannot change settings reads the language', () => {
    may.update = false
    open({}, 'vi')
    expect(screen.queryByRole('combobox', { name: 'Ngôn ngữ' })).not.toBeInTheDocument()
    expect(screen.getByText('Ngôn ngữ')).toBeInTheDocument()
    expect(screen.getByText('Chưa chọn')).toBeInTheDocument()
  })
})
