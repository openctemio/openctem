import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { I18nProvider } from '@/context/i18n-provider'
import { ModuleGate } from '../module-gate'

vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useTenantModules: () => ({ moduleIds: ['findings'], subModules: {}, isLoading: false }),
}))

describe('ModuleGate in Vietnamese', () => {
  it('says in Vietnamese that the module is off', () => {
    render(
      <I18nProvider locale="vi">
        <ModuleGate moduleId="assets">
          <p>inside</p>
        </ModuleGate>
      </I18nProvider>
    )
    expect(screen.getByText('Chưa có module này')).toBeInTheDocument()
    expect(screen.getByText('Tổ chức của bạn chưa bật module assets.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Quay lại/ })).toBeInTheDocument()
  })
})
