import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'

import { ExposureQuickActions } from '../components/exposure-state-actions'
import type { ExposureEvent } from '@/lib/api/exposure-types'

// A viewer is not offered Start progress, Resolve or Reactivate as if they
// worked: each is disabled before any dialog opens, with the permission the
// API's own route gate names (UX-110).
let held: string[] = []
vi.mock('@/lib/permissions/hooks', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions/hooks')>()),
  usePermissions: () => ({ permissions: held, tenantRole: 'viewer' }),
}))
vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  useHasPermission: () => true,
}))
vi.mock('../hooks/use-exposures', () => ({
  resolveExposure: vi.fn(),
  acceptExposure: vi.fn(),
  markExposureFalsePositive: vi.fn(),
  reactivateExposure: vi.fn(),
  startExposureProgress: vi.fn(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const active = { id: 'e1', state: 'active', title: 'Open port' } as unknown as ExposureEvent
const resolved = { id: 'e2', state: 'resolved', title: 'Open port' } as unknown as ExposureEvent

describe('exposure state moves for a read-only caller', () => {
  beforeEach(() => {
    held = []
  })

  it('disables Start progress and Resolve with the permissions the route needs', () => {
    render(<ExposureQuickActions exposure={active} />)
    for (const name of ['Start progress', 'Resolve']) {
      const button = screen.getByRole('button', { name })
      expect(button).toBeDisabled()
    }
    const reason = screen.getAllByLabelText(/You need the permissions? /)
    expect(reason.length).toBeGreaterThanOrEqual(2)
  })

  it('disables Reactivate on a closed exposure', () => {
    render(<ExposureQuickActions exposure={resolved} />)
    expect(screen.getByRole('button', { name: 'Reactivate' })).toBeDisabled()
  })

  it('offers them to a caller who holds the route permissions', () => {
    held = ['findings:write', 'findings:exposures:triage']
    render(<ExposureQuickActions exposure={active} />)
    expect(screen.getByRole('button', { name: 'Start progress' })).toBeEnabled()
    expect(screen.getByRole('button', { name: 'Resolve' })).toBeEnabled()
  })
})
