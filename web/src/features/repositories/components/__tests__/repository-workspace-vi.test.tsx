/**
 * The repository page in Vietnamese: no word the page writes itself is left in
 * English (names, finding titles and what a code host sends are data).
 */
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { I18nProvider } from '@/context/i18n-provider'

const h = vi.hoisted(() => ({
  tab: '',
  policy: {} as Record<string, unknown> | undefined,
  asset: { status: 'active', visibility: 'private' },
}))

vi.mock('@/context/tenant-provider', async (orig) => ({
  ...(await orig<typeof import('@/context/tenant-provider')>()),
  useTenant: () => ({ currentTenant: { id: 't1' } }),
}))

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(h.tab ? { tab: h.tab } : {}),
  usePathname: () => '/assets/r1',
}))

const bySeverity = { critical: 1, high: 2, medium: 3, low: 0, info: 0, none: 0 }

vi.mock('@/features/repositories', async (orig) => ({
  ...(await orig<typeof import('@/features/repositories')>()),
  useRepository: () => ({
    data: {
      id: 'r1',
      name: 'gitlab.example.com/a/b',
      type: 'repository',
      criticality: 'medium',
      status: h.asset.status,
      risk_score: 0,
      finding_count: 2,
      repository: {
        asset_id: 'r1',
        full_name: 'gitlab.example.com/a/b',
        visibility: h.asset.visibility,
      },
    },
    mutate: vi.fn(),
  }),
  useRepositoryBranches: () => ({
    data: [
      {
        id: 'b1',
        name: 'main',
        type: 'main',
        isDefault: true,
        scanStatus: 'passed',
        findingsSummary: { total: 6, bySeverity },
      },
    ],
  }),
}))

vi.mock('@/features/findings/api/use-findings-api', () => ({
  useFindingsApi: () => ({
    data: {
      data: [
        {
          id: 'f1',
          title: 'x1',
          severity: 'critical',
          status: 'new',
          source: 'secret',
          sla_status: 'on_track',
        },
        {
          id: 'f2',
          title: 'x2',
          severity: 'high',
          status: 'resolved',
          source: 'container',
          sla_status: 'warning',
        },
      ].map((f) => ({ ...f, first_detected_at: '2026-12-01T10:00:00Z' })),
      total: 2,
      total_pages: 1,
    },
    isLoading: false,
  }),
}))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({ useModuleEnabled: () => true }))
vi.mock('@/features/sla/api/use-sla-policies-api', async (orig) => ({
  ...(await orig<Record<string, unknown>>()),
  useAssetSlaPolicyApi: () => ({ data: h.policy, isLoading: false }),
}))
vi.mock('@/features/ci-runners/components/ci-repository-summary', () => ({
  CIRepositorySummaryCard: () => null,
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => true }),
  Can: ({ children }: { children: React.ReactNode }) => <>{children}</>,
}))

import { RepositoryWorkspace } from '../repository-workspace'

/** Everything a person reads or hears: text, aria-label, title, placeholder. */
function everythingShown(): string {
  const parts: string[] = []
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT)
  while (walk.nextNode()) parts.push(walk.currentNode.textContent ?? '')
  document.body.querySelectorAll('[aria-label],[title],[placeholder]').forEach((el) => {
    for (const a of ['aria-label', 'title', 'placeholder']) parts.push(el.getAttribute(a) ?? '')
  })
  return parts.join('\n')
}

// Words that are only English here; Vietnamese text without accents never matches.
const ENGLISH =
  /\b(the|no|not|and|of|on|off|to|is|for|with|found|resolved|scanner|active|private|public|critical|high|medium|low|info|track|warning|overdue|policy|defaults|findings?|loading|loaded|yet|activity|branch|branches|severity|status|search|filter|show|open|last|scan|scans|detection|security|settings|next|previous|more|delete|archive)\b/gi

beforeAll(() => {
  globalThis.ResizeObserver ??= class {
    observe() {}
    unobserve() {}
    disconnect() {}
  } as unknown as typeof ResizeObserver
})
beforeEach(() => {
  h.asset = { status: 'active', visibility: 'private' }
  h.policy = {
    is_platform_default: true,
    name: 'Platform defaults',
    critical_days: 2,
    high_days: 15,
    medium_days: 30,
    low_days: 60,
    info_days: 0,
    warning_threshold_pct: 80,
    escalation_enabled: true,
  }
})

function english(): string[] {
  return everythingShown()
    .split('\n')
    .filter((line) => line.match(ENGLISH))
}

describe('repository page in Vietnamese', () => {
  it.each(['overview', 'branches', 'findings', 'settings'])('%s has no English', async (tab) => {
    h.tab = tab
    render(
      <I18nProvider locale="vi">
        <RepositoryWorkspace repositoryId="r1" />
      </I18nProvider>
    )
    expect(english()).toEqual([])
    if (tab !== 'overview') return
    await userEvent.click(screen.getByRole('button', { name: /Hoạt động/ }))
    expect(english()).toEqual([])
  })

  it('says in Vietnamese that the policy could not be loaded', () => {
    h.tab = 'settings'
    h.policy = undefined
    render(
      <I18nProvider locale="vi">
        <RepositoryWorkspace repositoryId="r1" />
      </I18nProvider>
    )
    expect(english()).toEqual([])
  })

  it('shows a state and a visibility it does not know as they are', () => {
    h.tab = 'overview'
    h.asset = { status: 'frozen', visibility: 'partners' }
    render(
      <I18nProvider locale="vi">
        <RepositoryWorkspace repositoryId="r1" />
      </I18nProvider>
    )
    expect(screen.getByText('frozen')).toBeInTheDocument()
    expect(screen.getByText('partners')).toBeInTheDocument()
  })
})
