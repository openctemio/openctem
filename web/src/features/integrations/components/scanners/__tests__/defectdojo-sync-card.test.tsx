import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const state = vi.hoisted(() => ({ manage: true, rows: [] as unknown[] }))
vi.mock('@/lib/permissions', () => ({
  Permission: { IntegrationsManage: 'integrations:manage' },
  usePermissions: () => ({ can: () => state.manage }),
}))
const api = vi.hoisted(() => ({ enabled: vi.fn() }))
vi.mock('@/features/integrations/api/use-integrations-api', () => ({
  useSecurityIntegrationsApi: (enabled: boolean) => {
    api.enabled(enabled)
    return { data: { data: state.rows } }
  },
}))
const client = vi.hoisted(() => ({ post: vi.fn() }))
vi.mock('@/lib/api/client', () => ({ post: client.post }))
const toasts = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast: toasts }))

import { DefectDojoSyncCard } from '../defectdojo-sync-card'

beforeEach(() => {
  vi.clearAllMocks()
  state.manage = true
  state.rows = [{ provider: 'defectdojo', status: 'connected' }]
  client.post.mockResolvedValue({ findings_pulled: 5, findings_created: 3, findings_updated: 2 })
})

describe('DefectDojoSyncCard', () => {
  it('syncs and reports the counts', async () => {
    render(<DefectDojoSyncCard />)
    await userEvent.click(screen.getByRole('button', { name: /Sync now/ }))
    await waitFor(() =>
      expect(client.post).toHaveBeenCalledWith('/api/v1/integrations/defectdojo/sync')
    )
    expect(toasts.success).toHaveBeenCalledWith('5 findings pulled: 3 new, 2 updated')
  })

  it('shows the API error', async () => {
    client.post.mockRejectedValue(new Error('no connected DefectDojo integration'))
    render(<DefectDojoSyncCard />)
    await userEvent.click(screen.getByRole('button', { name: /Sync now/ }))
    await waitFor(() => expect(toasts.error).toHaveBeenCalled())
  })

  it('is hidden without integrations:manage and does not list integrations', () => {
    state.manage = false
    const { container } = render(<DefectDojoSyncCard />)
    expect(container).toBeEmptyDOMElement()
    expect(api.enabled).toHaveBeenCalledWith(false)
  })

  it('is hidden without a DefectDojo integration', () => {
    state.rows = [{ provider: 'tenable', status: 'connected' }]
    const { container } = render(<DefectDojoSyncCard />)
    expect(container).toBeEmptyDOMElement()
  })
})
