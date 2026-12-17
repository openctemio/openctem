import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { TrustConfigForm } from '../components/ci-trust-form'
import { isSelfManagedGitlab } from '../lib/connect'
import type { CITrustConfig } from '../types'

const mockSave = vi.fn()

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
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const selfManaged = {
  id: 'c1',
  name: 'GitLab acme',
  provider: 'gitlab',
  issuer: 'https://gitlab.example.com',
  audience: 'openctem:tenant:t-123',
  enabled: true,
  rules: { owners: ['acme'] },
} as unknown as CITrustConfig

const form = (config: CITrustConfig) =>
  render(<TrustConfigForm inline config={config} onClose={vi.fn()} onSaved={vi.fn()} />)

describe('every project on this GitLab', () => {
  beforeEach(() => {
    mockSave.mockReset()
    mockSave.mockResolvedValue(selfManaged)
  })

  it('is offered for a self-managed GitLab only', () => {
    expect(isSelfManagedGitlab('gitlab.example.com')).toBe(true)
    expect(isSelfManagedGitlab('https://gitlab.example.com:8443/')).toBe(true)
    expect(isSelfManagedGitlab('')).toBe(false)
    expect(isSelfManagedGitlab('https://gitlab.com')).toBe(false)
    expect(isSelfManagedGitlab('https://GitLab.com.')).toBe(false)
    expect(isSelfManagedGitlab('eu.gitlab.com')).toBe(false)
    form({ ...selfManaged, issuer: 'https://gitlab.com' } as CITrustConfig)
    expect(
      screen.queryByRole('switch', { name: 'Accept every project on this GitLab' })
    ).not.toBeInTheDocument()
  })

  it('asks before turning it on, then saves it accepting new projects on every branch', async () => {
    form(selfManaged)
    await userEvent.click(
      screen.getByRole('switch', { name: 'Accept every project on this GitLab' })
    )
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('Any user of this GitLab can create a project')
    expect(dialog).toHaveTextContent('accepted automatically')
    expect(dialog).not.toHaveTextContent('Protected branches and tags only')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Accept every project' }))
    expect(screen.getByTestId('ci-trust-all-projects')).toHaveTextContent(
      'accepted automatically and listed in New repositories'
    )
    expect(
      screen.getByRole('switch', { name: 'Tighten: protected branches and tags only' })
    ).not.toBeChecked()
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    const body = mockSave.mock.calls[0][0].body
    expect(body.rules).toMatchObject({
      all_repositories: true,
      new_repositories: 'accept',
      notify_new_groups: true,
      require_protected_ref: false,
      owners: ['acme'],
    })
  })

  it('cancelling the question leaves it off', async () => {
    form(selfManaged)
    await userEvent.click(
      screen.getByRole('switch', { name: 'Accept every project on this GitLab' })
    )
    const dialog = await screen.findByRole('alertdialog')
    await userEvent.click(within(dialog).getByRole('button', { name: /cancel/i }))
    expect(screen.queryByTestId('ci-trust-all-projects')).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(mockSave.mock.calls[0][0].body.rules).not.toHaveProperty('all_repositories')
  })

  it('keeps the advanced choices folded, and saves them', async () => {
    form({
      ...selfManaged,
      rules: { all_repositories: true, notify_new_groups: true, require_protected_ref: true },
    } as CITrustConfig)
    expect(screen.getByTestId('ci-trust-all-projects')).toBeInTheDocument()
    // No owners needed: Save is enabled.
    expect(screen.queryByRole('switch', { name: /hold new projects/i })).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'More rules' }))
    const hold = screen.getByRole('switch', { name: /hold new projects/i })
    expect(hold).not.toBeChecked()
    await userEvent.click(hold)
    expect(screen.getByTestId('ci-trust-all-projects')).toHaveTextContent(
      'waits in New repositories'
    )
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(mockSave.mock.calls[0][0].body.rules).toMatchObject({
      all_repositories: true,
      new_repositories: 'hold',
      notify_new_groups: true,
      require_protected_ref: true,
    })
  })

  it('opens a connection that holds new projects with the switch on', () => {
    form({
      ...selfManaged,
      rules: { all_repositories: true, new_repositories: 'hold' },
    } as CITrustConfig)
    // Folded rules open because a tightening switch is on.
    expect(screen.getByRole('switch', { name: /hold new projects/i })).toBeChecked()
  })

  it('turning it off needs at least one owner or repository', async () => {
    form({ ...selfManaged, rules: { all_repositories: true } } as CITrustConfig)
    await userEvent.click(
      screen.getByRole('switch', { name: 'Accept every project on this GitLab' })
    )
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
  })
})

describe('a new connection', () => {
  it('says why a shared service needs its own group named', () => {
    render(<TrustConfigForm inline config={null} onClose={vi.fn()} onSaved={vi.fn()} />)
    expect(screen.getByTestId('ci-trust-shared')).toHaveTextContent(
      'Anyone can run pipelines on a shared service'
    )
    expect(screen.queryByTestId('ci-trust-all-projects')).not.toBeInTheDocument()
  })

  it('offers protected branches and holding new projects as tightening, off', () => {
    form({ ...selfManaged, rules: { all_repositories: true } } as CITrustConfig)
    expect(
      screen.getByRole('switch', { name: 'Tighten: protected branches and tags only' })
    ).not.toBeChecked()
    expect(screen.getByLabelText('Tighten: branches and tags')).toHaveValue('')
    expect(screen.queryByTestId('ci-trust-shared')).not.toBeInTheDocument()
  })
})

describe('runs per hour limit', () => {
  beforeEach(() => {
    mockSave.mockReset()
    mockSave.mockResolvedValue(selfManaged)
  })

  it('keeps a raised limit when another field is saved', async () => {
    form({ ...selfManaged, rules: { owners: ['acme'], max_runs_per_hour: 1200 } } as CITrustConfig)
    // Folded under More rules, opened because a limit is set.
    expect(screen.getByLabelText('Runs per hour limit')).toHaveValue(1200)
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(mockSave.mock.calls[0][0].body.rules).toMatchObject({ max_runs_per_hour: 1200 })
  })

  it('empty sends no limit (the default)', async () => {
    form(selfManaged)
    await userEvent.click(screen.getByRole('button', { name: 'More rules' }))
    await userEvent.type(screen.getByLabelText('Runs per hour limit'), '50')
    await userEvent.clear(screen.getByLabelText('Runs per hour limit'))
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(mockSave.mock.calls[0][0].body.rules).not.toHaveProperty('max_runs_per_hour')
  })
})
