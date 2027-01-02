import { describe, expect, it, vi } from 'vitest'
import { render } from '@testing-library/react'

// The list says its count once, in its title row (data-slot="list-count").
const fleet = vi.hoisted(() => ({
  items: [
    { id: 'a', name: 'alpha', type: 'worker', status: 'active', execution_mode: 'daemon' },
    { id: 'b', name: 'beta', type: 'worker', status: 'active', execution_mode: 'daemon' },
  ],
}))
const idle = { data: undefined, error: undefined, isLoading: false, mutate: vi.fn() }

vi.mock('next/navigation', () => ({
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
  usePathname: () => '/sensors',
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  useHasPermission: () => false,
  Can: () => null,
}))
vi.mock('@/lib/api/sensor-hooks', () => ({
  useAllSensors: () => ({ ...idle, data: fleet }),
  useTenantSensorStats: () => idle,
  useRemovedSensors: () => idle,
  useActivateSensor: () => ({ trigger: vi.fn() }),
  useResumeSensor: () => ({ trigger: vi.fn() }),
  invalidateSensorsCache: vi.fn(),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: null, tenants: [] }),
}))
vi.mock('@/lib/api/scan-zone-hooks', () => ({ useScanZones: () => idle }))
vi.mock('@/lib/api/sensor-pairing-hooks', () => ({ useSensorIdentityPolicy: () => idle }))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({ useModuleEnabled: () => false }))
vi.mock('@/features/platform', () => ({ PlatformScanningCard: () => null }))
vi.mock('../held-results-panel', () => ({
  HeldResultsPanel: () => null,
  useHeldResultCount: () => 0,
}))
vi.mock('../sensor-table', () => ({ SensorTable: () => null }))
vi.mock('../sensor-lifecycle-dialogs', () => ({ SensorLifecycleDialogs: () => null }))
vi.mock('../../lib/use-sensor-action-perms', () => ({ useSensorActionPerms: () => ({}) }))

import { SensorsSection } from '../sensors-section'

describe('SensorsSection list count', () => {
  it('says how many sensors the list shows, once', () => {
    const { container } = render(<SensorsSection title="Sensors" />)
    const counts = container.querySelectorAll('[data-slot="list-count"]')
    expect(counts).toHaveLength(1)
    expect(counts[0].textContent).toContain('2')
  })
})
