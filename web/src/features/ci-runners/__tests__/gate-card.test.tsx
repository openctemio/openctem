/**
 * The gate policies on /ci-cd: the severity in the reader's language, and a
 * button that fits a phone.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { I18nProvider } from '@/context/i18n-provider'
import type { CIGatePolicy } from '../types'

const policies = [
  { id: 'p-1', scope_type: 'tenant', mode: 'enforce', fail_on_severity: 'high' },
  { id: 'p-2', scope_type: 'repository', scope_id: 'r-1', fail_on_severity: 'critical' },
] as CIGatePolicy[]

vi.mock('../api/use-ci', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../api/use-ci')>()),
  useSaveGatePolicy: () => ({ trigger: vi.fn(), isMutating: false }),
  useDeleteGatePolicy: () => ({ trigger: vi.fn(), isMutating: false }),
  useGatePolicies: () => ({ data: { data: policies }, isLoading: false, mutate: vi.fn() }),
}))
vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => true, isLoading: false }),
}))
vi.mock('@/features/threat-model/hooks/use-threat-model-refs', () => ({
  useAssetNameMap: () => ({ nameFor: () => 'shop/web' }),
}))
vi.mock('../components/ci-repository-picker', () => ({ CIRepositoryPicker: () => null }))
vi.mock('@/features/shared/components/rule-suggestions', () => ({ RuleSuggestions: () => null }))

import { CIGateSettings } from '../components/ci-gate-settings'

const show = (locale: 'en' | 'vi') =>
  render(
    <I18nProvider locale={locale}>
      <CIGateSettings />
    </I18nProvider>
  )

describe('the gate policies', () => {
  beforeEach(() => {
    Element.prototype.scrollIntoView = vi.fn()
    Element.prototype.hasPointerCapture = vi.fn(() => false)
  })

  it('name the severity in the language of the page', async () => {
    show('vi')
    expect(await screen.findByText('Thất bại khi: Cao trở lên')).toBeInTheDocument()
    expect(screen.getByText('Thất bại khi: Nghiêm trọng trở lên')).toBeInTheDocument()
    await userEvent.click(screen.getAllByRole('button', { name: 'Sửa' })[0])
    const pick = within(await screen.findByRole('dialog')).getByRole('combobox', {
      name: 'Thất bại theo mức độ',
    })
    expect(pick).toHaveTextContent('Cao trở lên')
    await userEvent.click(pick)
    expect(screen.getAllByRole('option').map((o) => o.textContent)).toEqual([
      'Nghiêm trọng trở lên',
      'Cao trở lên',
      'Trung bình trở lên',
      'Thấp trở lên',
      'Không',
    ])
  })

  it.each([
    ['en', 'Add a policy', 'Add a policy for a business unit or a repository'],
    ['vi', 'Thêm chính sách', 'Thêm chính sách cho đơn vị kinh doanh hoặc kho mã'],
  ] as const)(
    'have a short button with its full name for a screen reader (%s)',
    async (l, text, name) => {
      show(l)
      expect((await screen.findByRole('button', { name })).textContent?.trim()).toBe(text)
    }
  )
})
