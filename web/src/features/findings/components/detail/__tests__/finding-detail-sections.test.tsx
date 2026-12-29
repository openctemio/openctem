import { describe, it, expect, vi } from 'vitest'
import { act, fireEvent, render, screen, within } from '@testing-library/react'
import type { FindingDetail } from '../../../types'

// The score breakdown is fetched only while "How this was scored" is open (closed by default).
const explain = vi.hoisted(() => vi.fn(() => ({ explanation: null, isLoading: false })))
vi.mock('../../../api/use-finding-priority-explanation', () => ({
  useFindingPriorityExplanation: explain,
}))
// SLA windows come from the asset's effective policy on the API.
const slaPolicy = vi.hoisted(() =>
  vi.fn((_assetId?: string | null) => ({
    data: { p0_days: 3, p1_days: 9, p2_days: 20, p3_days: 40 },
  }))
)
vi.mock('@/features/sla/api/use-sla-policies-api', () => ({
  useEffectiveSlaPolicy: slaPolicy,
}))
vi.mock('@/lib/clipboard', () => ({ copyToClipboard: vi.fn(async () => true) }))

const { FindingWhyItMatters } = await import('../finding-why-it-matters')
const { FindingFixCard } = await import('../finding-fix-card')

function finding(over: Partial<FindingDetail> = {}): FindingDetail {
  return {
    id: 'f1',
    title: 'cross-spawn ReDoS vulnerability',
    description: '',
    severity: 'high',
    status: 'new',
    source: 'sca',
    assets: [
      {
        id: 'dcdc1111-0000-0000-0000-000000000001',
        type: 'website',
        name: 'demo-web-storefront',
        criticality: 'critical',
        exposure: 'public',
        isInternetAccessible: true,
      },
    ],
    evidence: [],
    remediation: { description: '', steps: [], references: [], progress: 0 },
    relatedFindings: [],
    discoveredAt: '2026-05-07T00:00:00Z',
    createdAt: '2026-05-07T00:00:00Z',
    updatedAt: '2026-05-07T00:00:00Z',
    activities: [],
    cve: 'CVE-2024-21538',
    priorityClass: 'P1',
    priorityClassReason: 'high severity, reachable, no compensating controls',
    reachableFromCount: 1,
    isInternetAccessible: true,
    epssScore: 0.00868,
    epssPercentile: 57.276,
    component: {
      name: 'cross-spawn',
      version: '7.0.3',
      ecosystem: 'npm',
      fixedIn: '7.0.5',
      dependencyType: 'transitive',
      manifestFile: 'package.json',
    },
    advisory: {
      cveId: 'CVE-2024-21538',
      exploitAvailable: false,
      exploitMaturity: 'none',
      fixedVersions: ['7.0.5', '6.0.6'],
      references: [],
    },
    ...over,
  }
}

describe('FindingWhyItMatters', () => {
  it('gives a closed finding no deadline', () => {
    for (const status of ['resolved', 'false_positive', 'accepted'] as const) {
      const { unmount } = render(<FindingWhyItMatters finding={finding({ status })} />)
      const panel = screen.getByRole('region', { name: 'Why it matters' })
      expect(within(panel).queryByText(/fix within/)).not.toBeInTheDocument()
      unmount()
    }
  })

  it('leads with the P-class and the reason, then the grouped signals', () => {
    render(<FindingWhyItMatters finding={finding()} />)
    const panel = screen.getByRole('region', { name: 'Why it matters' })
    expect(within(panel).getByRole('img', { name: 'Priority P1, Urgent' })).toHaveTextContent(
      'P1 Urgent'
    )
    // The P1 window of the finding's asset, as the API reports it.
    expect(within(panel).getByText('fix within 9 days')).toBeInTheDocument()
    expect(slaPolicy).toHaveBeenCalledWith('dcdc1111-0000-0000-0000-000000000001')
    expect(
      within(panel).getByText('High severity, reachable, no compensating controls.')
    ).toBeInTheDocument()
    expect(within(panel).getByRole('list', { name: 'Exploitation' })).toHaveTextContent(
      'No known exploit'
    )
    expect(within(panel).getByRole('list', { name: 'Exposure' })).toHaveTextContent(
      'Internet-facing'
    )
    expect(within(panel).getByRole('list', { name: 'Business impact' })).toHaveTextContent(
      'Critical asset'
    )
    // The groups that have chips share the column in equal parts (auto-fit),
    // not a row sized to their chips and not three fixed thirds.
    const groups = panel.querySelector('[data-slot="signal-groups"]') as HTMLElement
    expect(groups.className).toMatch(/grid-cols-\[repeat\(auto-fit,/)
    expect(groups.className).not.toMatch(/\bflex-wrap\b|grid-cols-3/)
    // Each chip says which way it pushes, for screen readers.
    expect(within(panel).getByText('Internet-facing').parentElement).toHaveTextContent(
      'raises priority'
    )
  })

  it('explains an attribution cap and links to verify ownership', () => {
    const assetId = '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b'
    render(
      <FindingWhyItMatters
        finding={finding({
          priorityClass: 'P2',
          priorityClassReason:
            'KEV-listed, reachable, capped at P2 until ownership is confirmed (was P0; asset attribution: needs_review)',
          assets: [{ id: assetId, type: 'domain', name: 'api.acme.io' }],
        })}
      />
    )
    const note = screen.getByRole('note', { name: 'Ownership not confirmed' })
    expect(note).toHaveTextContent('held at P2')
    expect(within(note).getByRole('link', { name: 'Verify ownership' })).toHaveAttribute(
      'href',
      `/assets/${assetId}`
    )
  })

  it('shows no ownership note for an uncapped finding', () => {
    render(<FindingWhyItMatters finding={finding()} />)
    expect(screen.queryByRole('note', { name: 'Ownership not confirmed' })).toBeNull()
  })

  it('keeps how the finding was scored closed, and reads nothing, until opened', () => {
    explain.mockClear()
    render(<FindingWhyItMatters finding={finding()} />)
    const details = screen.getByText('How this was scored').closest('details')!
    expect(details.open).toBe(false)
    expect(explain).not.toHaveBeenCalled()
    act(() => {
      details.open = true
      fireEvent(details, new Event('toggle'))
    })
    expect(explain).toHaveBeenCalledTimes(1)
    expect(explain).toHaveBeenCalledWith('f1')
  })

  it('shows the breakdown once how the finding was scored is opened', () => {
    explain.mockClear()
    explain.mockReturnValue({
      explanation: {
        source: 'cascade',
        score_breakdown: {
          score: 12.5,
          impact: 3.5,
          likelihood: 5,
          exposure: 4,
          control_reduction: 0,
        },
      },
      isLoading: false,
    } as never)
    render(<FindingWhyItMatters finding={finding()} />)
    const details = screen.getByText('How this was scored').closest('details')!
    act(() => {
      details.open = true
      fireEvent(details, new Event('toggle'))
    })
    expect(explain).toHaveBeenCalledWith('f1')
    expect(screen.getByText('12.5')).toBeInTheDocument()
    expect(screen.getByText('Sum of three 0 to 5 scores. Explains the class only.')).toBeVisible()
    const meter = screen.getByRole('meter', { name: 'Likelihood' })
    expect(meter).toHaveAttribute('aria-valuenow', '5')
    expect(meter.querySelector('[data-slot="sub-score-fill"]')?.className).toContain('bg-prio-0')
    expect(screen.getByRole('meter', { name: 'Impact' }).parentElement).toHaveAttribute(
      'data-band',
      'P1'
    )
    explain.mockReturnValue({ explanation: null, isLoading: false })
  })

  it('never asks the SLA policy of a nil or free-text asset id', () => {
    slaPolicy.mockClear()
    render(
      <FindingWhyItMatters
        finding={finding({
          assets: [{ id: '00000000-0000-0000-0000-000000000000', type: 'website', name: 'x' }],
        })}
      />
    )
    expect(slaPolicy).not.toHaveBeenCalledWith('00000000-0000-0000-0000-000000000000')
  })

  it('says the deadline follows the priority when the severity window differs', () => {
    slaPolicy.mockReturnValueOnce({
      data: { p0_days: 3, p1_days: 9, p2_days: 15, p3_days: 40, critical_days: 2, high_days: 15 },
    } as never)
    slaPolicy.mockReturnValueOnce({
      data: { p0_days: 3, p1_days: 9, p2_days: 15, p3_days: 40, critical_days: 2, high_days: 15 },
    } as never)
    render(<FindingWhyItMatters finding={finding({ priorityClass: 'P2', severity: 'critical' })} />)
    expect(document.querySelector('[data-slot="sla-basis"]')).toHaveTextContent(
      'The deadline follows the priority (P2: 15 days), not the severity (Critical: 2 days).'
    )
    // Said once: the "fix within" text carries no tooltip repeating it.
    expect(document.querySelector('[data-slot="priority-class-sla"]')).not.toHaveAttribute('title')
    expect(screen.getAllByText(/The deadline follows the priority/)).toHaveLength(1)
  })

  it('links what raised the priority: the crown jewel and the business unit', () => {
    render(
      <FindingWhyItMatters
        finding={finding({
          priorityClassReason:
            "In CISA KEV (known exploited) on crown jewel asset · criticality raised to critical by business unit 'Card payments'",
          assets: [{ ...finding().assets[0], isCrownJewel: true }],
        })}
      />
    )
    const row = document.querySelector('[data-slot="priority-source"]') as HTMLElement
    expect(within(row).getByRole('link', { name: 'Crown jewel' })).toHaveAttribute(
      'href',
      '/crown-jewels'
    )
    expect(within(row).getByRole('link', { name: 'Business unit Card payments' })).toHaveAttribute(
      'href',
      '/business-units?q=Card%20payments'
    )
  })

  it('does not say "Raised by Crown jewel" when the crown jewel changed nothing', () => {
    render(
      <FindingWhyItMatters
        finding={finding({
          priorityClassReason: 'high severity; reachability unknown',
          assets: [{ ...finding().assets[0], isCrownJewel: true }],
        })}
      />
    )
    expect(document.querySelector('[data-slot="priority-source"]')).toBeNull()
  })

  it('shows no source row when nothing on the business side raised it', () => {
    render(<FindingWhyItMatters finding={finding()} />)
    expect(document.querySelector('[data-slot="priority-source"]')).toBeNull()
  })

  it('renders nothing without a priority or any signal', () => {
    const { container } = render(
      <FindingWhyItMatters
        finding={finding({
          priorityClass: undefined,
          priorityClassReason: undefined,
          reachableFromCount: 0,
          isInternetAccessible: false,
          epssScore: undefined,
          advisory: undefined,
          assets: [],
        })}
      />
    )
    expect(container).toBeEmptyDOMElement()
  })
})

describe('FindingFixCard', () => {
  it('names the nearest fix of a CI dependency and what the upgrade fixes on the asset', () => {
    render(
      <FindingFixCard
        compact
        finding={finding({
          advisory: undefined,
          component: {
            name: 'Django',
            version: '4.2.20',
            ecosystem: 'pypi',
            fixedIn: '4.2.26',
            fixedVersions: ['5.2.8', '5.1.14', '4.2.26'],
            manifestFile: 'app/requirements.txt',
          },
          packageFix: {
            targetVersion: '4.2.30',
            majorUpgrade: false,
            openFindings: 3,
            resolvesCount: 2,
            truncated: false,
            resolves: [
              { id: 'a', title: 'SQL injection', severity: 'critical', cveId: 'CVE-2025-64459' },
              { id: 'b', title: 'DoS', severity: 'high', cveId: 'CVE-B' },
            ],
            remaining: [{ id: 'c', title: 'Needs 5.x', severity: 'medium', cveId: 'CVE-C' }],
            completeVersion: '5.1.14',
            completeMajor: true,
            completeResolves: 3,
          },
        })}
      />
    )
    const card = screen.getByRole('region', { name: 'Fix' })
    expect(card).toHaveTextContent('Upgrade Django4.2.204.2.26')
    expect(card).toHaveTextContent('Also fixed in 5.2.8, 5.1.14')
    expect(card).toHaveTextContent(
      'Upgrading Django to 4.2.30 fixes 2 of 3 open findings of this package on this asset.'
    )
    expect(within(card).getByRole('link', { name: /CVE-2025-64459/ })).toHaveAttribute(
      'href',
      '/findings/a'
    )
    expect(card).toHaveTextContent(
      'Upgrading to 5.1.14 fixes 3 of them, every one with a known fix.Major upgrade'
    )
  })

  it('says which dependency brings a transitive package in and links its lock file line', () => {
    render(
      <FindingFixCard
        compact
        finding={finding({
          repositoryUrl: 'https://github.com/acme/shop',
          commitSha: '3f1c2a9e',
          component: {
            name: 'body-parser',
            version: '1.19.0',
            ecosystem: 'npm',
            fixedIn: '1.20.3',
            dependencyType: 'transitive',
            dependencyPath: ['express@4.17.1', 'body-parser@1.19.0'],
            manifestFile: 'package-lock.json',
            manifestLine: 34,
          },
        })}
      />
    )
    const card = screen.getByRole('region', { name: 'Fix' })
    expect(card).toHaveTextContent('Transitive via express@4.17.1')
    expect(card).not.toHaveTextContent('express@4.17.1 → body-parser')
    expect(within(card).getByRole('link', { name: /package-lock\.json:34/ })).toHaveAttribute(
      'href',
      'https://github.com/acme/shop/blob/3f1c2a9e/package-lock.json#L34'
    )
  })

  it('shortens a long chain and keeps the line without a repository link', () => {
    const path = ['a@1', 'b@1', 'c@1', 'd@1', 'e@1', 'f@1', 'body-parser@1.19.0']
    render(
      <FindingFixCard
        compact
        finding={finding({
          component: {
            name: 'body-parser',
            version: '1.19.0',
            ecosystem: 'npm',
            fixedIn: '1.20.3',
            dependencyType: 'transitive',
            dependencyPath: path,
            manifestFile: 'package-lock.json',
            manifestLine: 34,
          },
        })}
      />
    )
    const card = screen.getByRole('region', { name: 'Fix' })
    const chain = within(card).getByText('Transitive via a@1 → … → e@1 → f@1')
    expect(chain).toHaveAttribute('title', 'a@1 → b@1 → c@1 → d@1 → e@1 → f@1')
    expect(card).toHaveTextContent('in package-lock.json:34')
    expect(within(card).queryByRole('link', { name: /package-lock/ })).toBeNull()
  })

  it('says direct for a direct dependency', () => {
    render(
      <FindingFixCard
        compact
        finding={finding({
          component: {
            name: 'lodash',
            version: '4.17.20',
            ecosystem: 'npm',
            fixedIn: '4.17.21',
            dependencyType: 'direct',
            dependencyPath: ['lodash@4.17.20'],
          },
        })}
      />
    )
    expect(screen.getByRole('region', { name: 'Fix' })).toHaveTextContent('Direct dependency')
  })

  it('flags a major upgrade', () => {
    render(
      <FindingFixCard
        compact
        finding={finding({
          component: {
            name: 'body-parser',
            version: '1.19.0',
            ecosystem: 'npm',
            fixedIn: '2.2.1',
            fixedInMajor: true,
          },
        })}
      />
    )
    expect(screen.getByRole('region', { name: 'Fix' })).toHaveTextContent('Major upgrade')
  })

  it('hides the plan when the finding is the only open one of its package', () => {
    render(
      <FindingFixCard
        compact
        finding={finding({
          packageFix: {
            targetVersion: '7.0.5',
            majorUpgrade: false,
            openFindings: 1,
            resolvesCount: 1,
            truncated: false,
            resolves: [],
            remaining: [],
          },
        })}
      />
    )
    expect(document.querySelector('[data-slot="package-fix-plan"]')).toBeNull()
  })

  it('says what the package plan is based on', () => {
    render(
      <FindingFixCard
        compact
        finding={finding({
          packageFix: {
            targetVersion: '7.0.5',
            majorUpgrade: false,
            openFindings: 2,
            resolvesCount: 2,
            truncated: false,
            resolves: [],
            remaining: [],
          },
        })}
      />
    )
    expect(document.querySelector('[data-slot="package-fix-plan"]')).toHaveTextContent(
      'Based on the fixes that were published, not on affected version ranges.'
    )
  })

  it('names the upgrade and gives the npm override for a transitive package', () => {
    render(<FindingFixCard finding={finding()} />)
    const card = screen.getByRole('region', { name: 'Fix' })
    expect(card).toHaveTextContent('Upgrade cross-spawn7.0.37.0.5')
    expect(card).toHaveTextContent('Transitive dependency, in package.json, npm')
    expect(card).toHaveTextContent('"cross-spawn": "^7.0.5"')
    expect(card).toHaveTextContent('Also fixed in 6.0.6')
    expect(within(card).getByRole('button', { name: 'Copy package.json overrides snippet' }))
  })

  it('compact: the action line only', () => {
    render(<FindingFixCard finding={finding()} compact />)
    expect(screen.queryByText(/overrides/)).not.toBeInTheDocument()
    expect(screen.getByRole('region', { name: 'Fix' })).toHaveTextContent('Upgrade cross-spawn')
  })

  it('renders nothing when there is no concrete fix', () => {
    const { container } = render(
      <FindingFixCard
        finding={finding({ source: 'sast', component: undefined, advisory: undefined })}
      />
    )
    expect(container).toBeEmptyDOMElement()
  })
})
