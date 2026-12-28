import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'

import UnitsPage from '@/app/(dashboard)/(scoping)/business-units/page'
import ServicesPage from '@/app/(dashboard)/(scoping)/business-services/page'

/** Setting Critical changes how findings on the assets rank: both forms say so. */

const getMock = vi.fn()
vi.mock('@/lib/api/client', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api/client')>()),
  get: (...a: unknown[]) => getMock(...a),
}))
vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  useHasPermission: () => true,
  useCanMutate: () => true,
  Can: ({ children }: { children: React.ReactNode }) => children,
}))
vi.mock('@/features/shared/components/gated-section-tabs', () => ({ GatedSectionTabs: () => null }))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1' } }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}
Element.prototype.hasPointerCapture ??= () => false
Element.prototype.scrollIntoView ??= () => {}

const NOTE = /its assets count as crown jewels/

describe.each([
  ['business unit', UnitsPage, /(add|new|create).*unit/i],
  ['business service', ServicesPage, /(add|new|create).*service/i],
])('the %s form', (_name, Page, open) => {
  beforeEach(() => {
    getMock.mockReset().mockResolvedValue({ data: [], total: 0 })
  })

  it('says what Critical does, and nothing for the other levels', async () => {
    render(
      <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
        <Page />
      </SWRConfig>
    )
    await userEvent.click((await screen.findAllByRole('button', { name: open }))[0])
    const control = await screen.findByRole('combobox', { name: 'Criticality' })
    expect(screen.queryByText(NOTE)).toBeNull()
    control.focus()
    await userEvent.keyboard('{Enter}')
    await userEvent.click(await screen.findByRole('option', { name: 'Critical' }))
    expect(screen.getByText(NOTE)).toBeInTheDocument()
    expect(screen.getByRole('combobox', { name: 'Criticality' })).toHaveAccessibleDescription(NOTE)
  })
})
