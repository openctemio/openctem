/**
 * No scan checks a key yet, so Settings > Leaked credentials does not offer the
 * switch.
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { I18nProvider } from '@/context/i18n-provider'

vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => true }),
}))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useModuleEnabled: () => true,
}))
vi.mock('@/features/credentials', () => ({
  CredentialStorageSettingsForm: () => null,
  KeyCheckSettings: () => <div>key check row</div>,
  useCredentialSettings: () => ({ data: {}, isLoading: false, mutate: vi.fn() }),
}))

import Page from '@/app/(dashboard)/settings/leaked-credentials/page'

describe('Settings › Leaked credentials before a scan can check keys', () => {
  it('does not show the key check row', () => {
    render(
      <I18nProvider locale="en">
        <Page />
      </I18nProvider>
    )
    expect(screen.getByRole('heading', { name: 'Leaked credentials' })).toBeVisible()
    expect(screen.queryByText('key check row')).toBeNull()
  })
})
