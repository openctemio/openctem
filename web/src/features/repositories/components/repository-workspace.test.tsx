import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'

vi.mock('@/context/tenant-provider', async (orig) => ({
  ...(await orig<typeof import('@/context/tenant-provider')>()),
  useTenant: () => ({ currentTenant: { id: 't1' } }),
}))

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
  usePathname: () => '/assets/r1',
}))

vi.mock('@/features/repositories', async (orig) => {
  const actual = await orig<typeof import('@/features/repositories')>()
  return {
    ...actual,
    useRepository: () => ({
      data: {
        id: 'r1',
        name: 'gitlab.example.com/group/app',
        type: 'repository',
        criticality: 'medium',
        status: 'active',
        scope: 'internal',
        exposure: 'private',
        risk_score: 0,
        finding_count: 203,
        first_seen: '2026-01-01T00:00:00Z',
        last_seen: '2026-01-01T00:00:00Z',
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:00:00Z',
        repository: {
          asset_id: 'r1',
          full_name: 'gitlab.example.com/group/app',
          web_url: 'https://gitlab.example.com/group/app',
        },
      },
      error: undefined,
      isLoading: false,
      mutate: vi.fn(),
    }),
    useRepositoryBranches: () => ({ data: [], isLoading: false }),
  }
})

// One page of 20 loaded, 203 in total.
vi.mock('@/features/findings/api/use-findings-api', () => ({
  useFindingsApi: () => ({
    data: { data: Array.from({ length: 20 }, () => ({})), total: 203, total_pages: 11 },
    isLoading: false,
  }),
}))

vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useModuleEnabled: () => false,
}))

vi.mock('@/lib/permissions', async (orig) => {
  const actual = await orig<typeof import('@/lib/permissions')>()
  return {
    ...actual,
    usePermissions: () => ({ can: () => true }),
    useHasPermission: () => true,
    Can: ({ children }: { children: React.ReactNode }) => <>{children}</>,
  }
})

import { RepositoryWorkspace } from './repository-workspace'

describe('RepositoryWorkspace', () => {
  it('says nothing about protections and scanners that nobody reported', async () => {
    // The answer carries no such fields: not read is not "off".
    render(<RepositoryWorkspace repositoryId="r1" />)
    await userEvent.setup().click(screen.getByRole('tab', { name: /Settings/ }))
    expect(screen.getByRole('tab', { name: /Settings/ })).toHaveAttribute('aria-selected', 'true')
    for (const text of [
      'Security features',
      'Secret scanning',
      'Dependency scanning',
      'Code scanning (SAST)',
      'Branch protection',
      'Signed commits',
      'Security policy',
      'Enabled scanners',
    ]) {
      expect(screen.queryByText(text)).toBeNull()
    }
  })

  it('counts the Findings tab by the total, not the loaded page', () => {
    render(<RepositoryWorkspace repositoryId="r1" />)
    const tab = screen.getByRole('tab', { name: /Findings/ })
    expect(tab.textContent).toContain('203')
    expect(tab.textContent).not.toMatch(/\b20\b(?!\d)/)
  })

  it('names the host provider for a repository with no stored provider', () => {
    render(<RepositoryWorkspace repositoryId="r1" />)
    expect(screen.getAllByText('GitLab').length).toBeGreaterThan(0)
    expect(screen.queryByText('GitHub')).toBeNull()
  })

  it('shows the key figures in the shared metric strip, each number once', () => {
    render(<RepositoryWorkspace repositoryId="r1" />)
    const strip = document.querySelector('[data-slot="metric-strip"]')
    expect(strip).not.toBeNull()
    expect(strip!.querySelectorAll('[data-slot="metric-tile"]').length).toBe(5)
    expect(screen.getByText('Critical and high')).toBeInTheDocument()
    expect(screen.queryByText('Critical/High')).toBeNull()
  })

  it('says nothing for a missing description', () => {
    render(<RepositoryWorkspace repositoryId="r1" />)
    expect(screen.queryByText('No description')).toBeNull()
  })
})
