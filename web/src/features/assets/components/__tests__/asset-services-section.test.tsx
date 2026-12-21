import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const perms = vi.hoisted(() => ({ write: true }))
vi.mock('@/lib/permissions', () => ({
  Permission: { AssetsRead: 'assets:read', AssetsWrite: 'assets:write' },
  usePermissions: () => ({ can: (p: string) => p === 'assets:read' || perms.write }),
  Can: ({ children }: { children: React.ReactNode }) => (perms.write ? children : null),
}))
const client = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn() }))
vi.mock('@/lib/api/client', () => ({ get: client.get, post: client.post }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

import { SWRConfig } from 'swr'
import { AssetServicesSection, parsePort } from '../asset-services-section'

const svc = {
  id: 's1',
  protocol: 'tcp',
  port: 443,
  service_type: 'https',
  exposure: 'public',
  is_public: true,
  tls_enabled: true,
  finding_count: 0,
}

function renderIt() {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
      <AssetServicesSection assetId="a1" />
    </SWRConfig>
  )
}

beforeEach(() => {
  perms.write = true
  vi.clearAllMocks()
  client.get.mockResolvedValue({ data: [svc], total: 1 })
  client.post.mockResolvedValue(svc)
})

describe('parsePort', () => {
  it('accepts 1..65535 only', () => {
    expect(parsePort('443')).toBe(443)
    expect(parsePort('0')).toBeNull()
    expect(parsePort('65536')).toBeNull()
    expect(parsePort('80a')).toBeNull()
  })
})

describe('AssetServicesSection', () => {
  it('lists the services of the asset', async () => {
    renderIt()
    expect(await screen.findByText('443/tcp')).toBeInTheDocument()
    expect(client.get).toHaveBeenCalledWith('/api/v1/assets/a1/services')
  })

  it('hides when empty and the caller cannot write', async () => {
    perms.write = false
    client.get.mockResolvedValue({ data: [], total: 0 })
    const { container } = renderIt()
    await waitFor(() => expect(client.get).toHaveBeenCalled())
    expect(container).toBeEmptyDOMElement()
  })

  it('hides the add button without write', async () => {
    perms.write = false
    renderIt()
    await screen.findByText('443/tcp')
    expect(screen.queryByRole('button', { name: 'Add service' })).toBeNull()
  })

  it('adds a service and refuses a bad port', async () => {
    renderIt()
    await userEvent.click(await screen.findByRole('button', { name: 'Add service' }))
    await userEvent.type(screen.getByLabelText('Port'), '70000')
    await userEvent.type(screen.getByLabelText('Service'), 'ssh')
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(client.post).not.toHaveBeenCalled()
    await userEvent.clear(screen.getByLabelText('Port'))
    await userEvent.type(screen.getByLabelText('Port'), '22')
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() =>
      expect(client.post).toHaveBeenCalledWith('/api/v1/assets/a1/services', {
        protocol: 'tcp',
        port: 22,
        service_type: 'ssh',
      })
    )
  })
})
