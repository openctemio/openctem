/**
 * Control testing: a person who may not add a control test finds the button
 * off with the reason, before filling a form that can only be refused; a
 * person who may gets a missing name and framework said under the fields.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, within } from '@testing-library/react'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), refresh: vi.fn() }),
  usePathname: () => '/control-testing',
  useSearchParams: () => new URLSearchParams(),
}))

const held = vi.hoisted(() => ({ permissions: [] as string[] }))
vi.mock('@/lib/permissions/hooks', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions/hooks')>()),
  usePermissions: () => ({
    permissions: held.permissions,
    tenantRole: 'viewer',
    isLoading: false,
    can: (p: string) => held.permissions.includes(p),
    canAny: (...p: string[]) => p.some((x) => held.permissions.includes(x)),
    canAll: (...p: string[]) => p.every((x) => held.permissions.includes(x)),
    isAtLeast: () => false,
  }),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', name: 'Acme', slug: 'acme', role: 'viewer' } }),
}))
vi.mock('@/features/validation/components/validation-coverage-card', () => ({
  ValidationCoverageCard: () => null,
}))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useModuleEnabled: () => true,
}))

const create = vi.fn()
const record = vi.fn()
vi.mock('@/features/simulation/api/use-simulation-api', () => ({
  useSimulationRuns: () => ({
    data: undefined,
    error: undefined,
    isLoading: false,
    mutate: () => {},
  }),
  useControlTests: () => ({
    data: {
      data: [
        {
          id: 'ct1',
          name: 'MFA enforcement',
          control_id: 'AC-2',
          framework: 'NIST',
          status: 'untested',
          risk_level: 'high',
        },
      ],
      total: 1,
    },
    isLoading: false,
    mutate: vi.fn(),
  }),
  useControlTestStats: () => ({ data: [], isLoading: false, mutate: vi.fn() }),
  useSimulations: () => ({ data: { data: [], total: 0 }, isLoading: false, mutate: vi.fn() }),
  useCreateControlTest: () => ({ trigger: create, isMutating: false }),
  useRecordControlTestResult: () => ({ trigger: record, isMutating: false }),
}))

import ControlTestingPage from '../page'

describe('control testing gates', () => {
  beforeEach(() => {
    create.mockReset()
    record.mockReset()
    held.permissions = []
  })

  it('keeps Add control test off, with the reason, without the permission', () => {
    held.permissions = ['validation:read']
    render(<ControlTestingPage />)

    const add = screen.getByRole('button', { name: /Add control test/ })
    expect(add).toBeDisabled()
    // The reason sits on the focusable wrapper: the sentence a refusal carries.
    expect(add.parentElement).toHaveAttribute(
      'aria-label',
      expect.stringContaining('You need the permission')
    )
    fireEvent.click(add)
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('says a missing name and framework under the fields, and sends nothing', () => {
    held.permissions = ['validation:read', 'validation:write']
    render(<ControlTestingPage />)

    const add = screen.getByRole('button', { name: /Add control test/ })
    expect(add).toBeEnabled()
    fireEvent.click(add)
    const dialog = screen.getByRole('dialog')
    fireEvent.submit(dialog.querySelector('form')!)

    expect(within(dialog).getByText('Give the control test a name.')).toBeInTheDocument()
    expect(within(dialog).getByText('Choose a framework.')).toBeInTheDocument()
    expect(dialog.querySelector('#ct-name')).toHaveAttribute('aria-invalid', 'true')
    expect(create).not.toHaveBeenCalled()

    // Typing the name clears its message; the other stays.
    fireEvent.change(dialog.querySelector('#ct-name')!, { target: { value: 'MFA check' } })
    expect(within(dialog).queryByText('Give the control test a name.')).not.toBeInTheDocument()
    expect(within(dialog).getByText('Choose a framework.')).toBeInTheDocument()
  })

  it('has no result chosen beforehand when recording a test result', () => {
    held.permissions = ['validation:read', 'validation:write']
    render(<ControlTestingPage />)
    fireEvent.click(
      screen.getByRole('button', { name: /Record a test result for MFA enforcement/ })
    )
    const dialog = screen.getByRole('dialog')
    // The field shows no answer, and a record without one is said under it.
    expect(within(dialog).getByRole('combobox', { name: /Result/ })).toHaveTextContent(
      'Choose a result'
    )
    fireEvent.submit(dialog.querySelector('form')!)
    expect(within(dialog).getByText('Choose a result.')).toBeInTheDocument()
    expect(dialog.querySelector('#ct-result')).toHaveAttribute('aria-invalid', 'true')
    expect(record).not.toHaveBeenCalled()
  })
})
