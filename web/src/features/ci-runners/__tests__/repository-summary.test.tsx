import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'

import {
  CIRepositorySummaryCard,
  GATE_SETTINGS_HREF,
  repositoryCICDHref,
} from '../components/ci-repository-summary'

const REPO = '11111111-2222-3333-4444-555555555555'

let runs: { data?: unknown; error?: unknown; isLoading?: boolean }
let gate: { data?: unknown }
let perms: string[]
const runsHook = vi.fn()

vi.mock('../api/use-ci', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../api/use-ci')>()),
  useCIRuns: (...args: unknown[]) => {
    runsHook(...args)
    return { mutate: vi.fn(), ...runs }
  },
  useRepositoryGateSettings: () => ({ mutate: vi.fn(), ...gate }),
}))
vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: (p: string) => perms.includes(p), isLoading: false }),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't-1', slug: 'acme', role: 'owner' } }),
}))
vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))

const gateWith = (mode: string) => ({
  data: { fields: [{ field: 'mode', value: mode, source: 'tenant' }] },
})

beforeEach(() => {
  perms = ['scans:ci:read']
  runs = { data: { data: [] }, isLoading: false }
  gate = gateWith('enforce')
  runsHook.mockClear()
})

describe('repository CI/CD summary card', () => {
  it('links to CI/CD for this repository and asks for one run of it', () => {
    render(<CIRepositorySummaryCard repositoryAssetId={REPO} />)
    expect(screen.getByRole('link', { name: 'Open in CI/CD' })).toHaveAttribute(
      'href',
      repositoryCICDHref(REPO)
    )
    expect(repositoryCICDHref(REPO)).toBe(`/ci-cd?repository=${REPO}`)
    expect(runsHook).toHaveBeenCalledWith({ repositoryAssetId: REPO, perPage: 1 })
  })

  it('says there are no runs yet', () => {
    render(<CIRepositorySummaryCard repositoryAssetId={REPO} />)
    expect(screen.getByText('No runs yet')).toBeInTheDocument()
  })

  it('shows a passing last run and the gate, read-only, with a link to change it', () => {
    runs = {
      data: {
        data: [{ id: 'r1', verdict: 'pass', status: 'done', created_at: '2026-12-01T10:00:00Z' }],
      },
    }
    render(<CIRepositorySummaryCard repositoryAssetId={REPO} />)
    expect(screen.getByText('Pass')).toBeInTheDocument()
    expect(screen.getByText('Blocks pull requests')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Change gate' })).toHaveAttribute(
      'href',
      GATE_SETTINGS_HREF
    )
    expect(screen.queryByRole('switch')).not.toBeInTheDocument()
  })

  it('shows a blocked last run', () => {
    runs = {
      data: {
        data: [{ id: 'r2', verdict: 'fail', status: 'done', created_at: '2026-12-01T10:00:00Z' }],
      },
    }
    render(<CIRepositorySummaryCard repositoryAssetId={REPO} />)
    expect(screen.getByText('Fail')).toBeInTheDocument()
  })

  it('shows a warn-only gate', () => {
    gate = gateWith('warn')
    render(<CIRepositorySummaryCard repositoryAssetId={REPO} />)
    expect(screen.getByText('Warns only')).toBeInTheDocument()
  })

  it('shows a loading state', () => {
    runs = { isLoading: true }
    render(<CIRepositorySummaryCard repositoryAssetId={REPO} />)
    expect(screen.getByTestId('ci-summary-loading')).toBeInTheDocument()
    expect(screen.queryByText('No runs yet')).not.toBeInTheDocument()
  })

  it('shows an error state when runs cannot be loaded', () => {
    runs = { error: Object.assign(new Error('boom'), { statusCode: 500 }), isLoading: false }
    render(<CIRepositorySummaryCard repositoryAssetId={REPO} />)
    expect(screen.queryByText('No runs yet')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: /retry|try again/i })).toBeInTheDocument()
  })

  it('shows nothing without scans:ci:read', () => {
    perms = []
    const { container } = render(<CIRepositorySummaryCard repositoryAssetId={REPO} />)
    expect(container).toBeEmptyDOMElement()
    expect(runsHook).not.toHaveBeenCalled()
  })

  it('says why the last run closed no findings', () => {
    runs = {
      data: {
        data: [{ id: 'r1', verdict: 'pass', status: 'evaluated', close_refusal: 'coverage_gap' }],
      },
    }
    render(<CIRepositorySummaryCard repositoryAssetId={REPO} />)
    expect(screen.getByText('This run closed no findings')).toBeInTheDocument()
  })

  it('stays quiet when the last run is a pull request run', () => {
    runs = {
      data: {
        data: [{ id: 'r1', verdict: 'pass', status: 'evaluated', close_refusal: 'not_a_push' }],
      },
    }
    render(<CIRepositorySummaryCard repositoryAssetId={REPO} />)
    expect(screen.queryByText('This run closed no findings')).not.toBeInTheDocument()
  })
})
