import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

vi.mock('@/features/integrations/api/use-integrations-api', () => ({
  useDeleteIntegrationApi: () => ({ trigger: vi.fn(), isMutating: false }),
  useSyncIntegrationApi: () => ({ trigger: vi.fn(), isMutating: false }),
  useConfirmConnectorScopeApi: () => ({ trigger: vi.fn(), isMutating: false }),
}))
vi.mock('@/features/findings/components/source-retirement', () => ({
  RetireSourceButton: () => null,
}))
vi.mock('@/lib/permissions', () => ({
  Can: ({ children }: { children: React.ReactNode }) => children,
  Permission: { IntegrationsManage: 'integrations:manage' },
}))

import { TenableConnectorCard } from '../tenable-connector-card'
import type { Integration } from '@/features/integrations/types/integration.types'
import type { Sensor } from '@/lib/api/sensor-types'

const integration = (config: Record<string, unknown>) =>
  ({
    id: 'i1',
    name: 'Tenable.sc',
    provider: 'tenable',
    category: 'security',
    status: 'connected',
    auth_type: 'api_key',
    config: { engine: 'tenable_sc', execution_mode: 'sensor', ...config },
  }) as unknown as Integration

const show = (config: Record<string, unknown>, sensor?: Sensor) =>
  render(
    <TenableConnectorCard
      integration={integration(config)}
      sensor={sensor}
      onEdit={vi.fn()}
      onChanged={vi.fn()}
    />
  )

describe('Tenable.sc connector card, where it runs', () => {
  it('says it runs on this platform, with no unknown sensor', () => {
    show({ placement: 'platform' })
    expect(screen.getByText('Runs on this platform')).toBeInTheDocument()
    expect(screen.queryByText(/unknown/i)).toBeNull()
    expect(screen.queryByText(/instance/i)).toBeNull()
  })

  it('names the sensor of an own connector', () => {
    show({ sensor_id: 's1', instance: 'default' }, { id: 's1', name: 'dc-sensor' } as Sensor)
    expect(screen.getByText('Runs on dc-sensor')).toBeInTheDocument()
  })
})
