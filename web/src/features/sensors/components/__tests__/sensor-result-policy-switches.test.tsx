import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import type { SensorResultPolicy } from '@/lib/api/sensor-result-hooks'

vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))
const perms = vi.hoisted(() => ({ granted: new Set<string>() }))
vi.mock('@/lib/permissions', () => ({
  Permission: { SensorsRead: 'sensors:read', SensorsWrite: 'sensors:write' },
  useHasPermission: (p: string) => perms.granted.has(p),
}))
const api = vi.hoisted(() => ({
  data: undefined as SensorResultPolicy | undefined,
  enabled: [] as boolean[],
  mutate: vi.fn(),
  update: vi.fn(),
}))
vi.mock('@/lib/api/sensor-result-hooks', () => ({
  useSensorResultPolicy: (enabled: boolean) => {
    api.enabled.push(enabled)
    return { data: api.data, isLoading: false, mutate: api.mutate }
  },
  updateSensorResultPolicy: api.update,
}))
const toasts = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast: toasts }))

import { SensorResultPolicySwitches } from '../sensor-result-policy-switches'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const policy: SensorResultPolicy = {
  mode: 'quarantine',
  allow_advisory_evidence: false,
  default_mode: 'quarantine',
  default_trusted_mode: 'warn',
  updated_at: null,
  updated_by: null,
}

beforeEach(() => {
  perms.granted = new Set(['sensors:read', 'sensors:write'])
  api.data = policy
  api.enabled = []
  vi.clearAllMocks()
  api.update.mockImplementation(async (b: Partial<SensorResultPolicy>) => ({ ...policy, ...b }))
})

describe('SensorResultPolicySwitches', () => {
  it('is hidden and does not fetch without sensors:read', () => {
    perms.granted = new Set()
    const { container } = render(<SensorResultPolicySwitches />)
    expect(container).toBeEmptyDOMElement()
    expect(api.enabled.every((e) => !e)).toBe(true)
  })

  it('is read-only without sensors:write', () => {
    perms.granted = new Set(['sensors:read'])
    render(<SensorResultPolicySwitches />)
    expect(screen.getByLabelText('Hold results for review')).toBeDisabled()
    expect(screen.getByLabelText('Keep advisory evidence')).toBeDisabled()
    expect(screen.queryByRole('link', { name: 'Review' })).toBeNull()
  })

  it('asks before applying results without review', async () => {
    render(<SensorResultPolicySwitches />)
    const hold = screen.getByLabelText('Hold results for review')
    expect(hold).toBeChecked()
    await userEvent.click(hold)
    expect(api.update).not.toHaveBeenCalled()
    await userEvent.click(screen.getByRole('button', { name: 'Apply results' }))
    await waitFor(() =>
      expect(api.update).toHaveBeenCalledWith({ mode: 'warn', allow_advisory_evidence: false })
    )
  })

  it('saves the advisory switch at once, keeping the mode', async () => {
    render(<SensorResultPolicySwitches />)
    await userEvent.click(screen.getByLabelText('Keep advisory evidence'))
    await waitFor(() =>
      expect(api.update).toHaveBeenCalledWith({
        mode: 'quarantine',
        allow_advisory_evidence: true,
      })
    )
  })
})
