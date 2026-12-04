import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { ApiClientError } from '@/lib/api/error-handler'
import { TrustConfigForm, changedConfig } from '../components/ci-trust-form'
import type { CITrustConfig } from '../types'

const mockSave = vi.fn()
const mockToastError = vi.fn()

vi.mock('../api/use-ci', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../api/use-ci')>()),
  useSaveTrustConfig: () => ({ trigger: mockSave, isMutating: false }),
  usePreviewTrustConfig: () => ({ trigger: vi.fn(), isMutating: false }),
  useCIRunnerRelease: () => undefined,
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't-123', slug: 'acme', role: 'owner' } }),
}))
vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => true, isLoading: false }),
}))
vi.mock('sonner', () => ({
  toast: { success: vi.fn(), error: (m: string) => mockToastError(m) },
}))

const opened = {
  id: 'c1',
  name: 'GitLab acme',
  provider: 'gitlab',
  issuer: 'https://gitlab.example.com',
  audience: 'openctem:tenant:t-123',
  enabled: true,
  rules: { owners: ['acme'] },
  updated_at: '2026-12-04T07:00:00.123456Z',
} as unknown as CITrustConfig
const current = {
  ...opened,
  name: 'Renamed by someone else',
  rules: { owners: ['acme', 'labs'] },
  updated_at: '2026-12-04T07:05:00.000001Z',
} as unknown as CITrustConfig

const changed = () => new ApiClientError('changed', 'CONFLICT', 409, { reason: 'changed', current })

describe('trust configuration changed by someone else', () => {
  beforeEach(() => {
    mockSave.mockReset()
    mockToastError.mockReset()
  })

  it('reads the current configuration only from a "changed" 409', () => {
    expect(changedConfig(changed())).toEqual(current)
    expect(changedConfig(new ApiClientError('taken', 'CONFLICT', 409))).toBeNull()
    expect(
      changedConfig(new ApiClientError('x', 'NOT_FOUND', 404, { reason: 'changed', current }))
    ).toBeNull()
    expect(changedConfig(new Error('x'))).toBeNull()
  })

  it('sends the version it was opened at, and on a conflict offers Reload', async () => {
    mockSave.mockRejectedValueOnce(changed())
    const reloaded = vi.fn()
    render(
      <TrustConfigForm
        inline
        config={opened}
        onClose={vi.fn()}
        onSaved={vi.fn()}
        onReloaded={reloaded}
      />
    )
    await userEvent.clear(screen.getByLabelText('Name'))
    await userEvent.type(screen.getByLabelText('Name'), 'Mine')
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(mockSave).toHaveBeenCalledWith(
      expect.objectContaining({
        id: 'c1',
        body: expect.objectContaining({ expected_updated_at: opened.updated_at, name: 'Mine' }),
      })
    )
    const notice = await screen.findByTestId('ci-trust-conflict')
    expect(notice).toHaveTextContent('Someone else changed this connection')
    expect(mockToastError).not.toHaveBeenCalled()
    // Saving again would only be refused again.
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()

    await userEvent.click(screen.getByRole('button', { name: 'Reload' }))
    expect(reloaded).toHaveBeenCalled()
    expect(screen.queryByTestId('ci-trust-conflict')).not.toBeInTheDocument()
    expect(screen.getByLabelText('Name')).toHaveValue('Renamed by someone else')
    expect(screen.getByLabelText('Owners')).toHaveValue('acme, labs')

    // The next save names the version just reloaded.
    mockSave.mockResolvedValueOnce(current)
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(mockSave).toHaveBeenLastCalledWith(
      expect.objectContaining({
        body: expect.objectContaining({ expected_updated_at: current.updated_at }),
      })
    )
  })

  it('a new configuration sends no version', async () => {
    mockSave.mockResolvedValueOnce(opened)
    render(<TrustConfigForm inline config={null} onClose={vi.fn()} onSaved={vi.fn()} />)
    await userEvent.type(screen.getByLabelText('Name'), 'New')
    await userEvent.type(screen.getByLabelText('Owners'), 'acme')
    await userEvent.click(screen.getByRole('button', { name: 'Add' }))
    expect(mockSave.mock.calls[0][0].body).not.toHaveProperty('expected_updated_at')
  })

  it('any other error is still a toast', async () => {
    mockSave.mockRejectedValueOnce(new ApiClientError('name taken', 'CONFLICT', 409))
    render(<TrustConfigForm inline config={opened} onClose={vi.fn()} onSaved={vi.fn()} />)
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(mockToastError).toHaveBeenCalled()
    expect(screen.queryByTestId('ci-trust-conflict')).not.toBeInTheDocument()
  })
})
