/**
 * What the finding page's bands, properties and Scanner output say, value by
 * value (server/docs/specs/finding-detail-order.md, R6): a change of order or
 * alignment may move a value, never lose it.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { SWRConfig } from 'swr'
import type { FindingDetail } from '../../../types'
import type { FindingTriage } from '../../../hooks/use-finding-triage'

const ID = '01a21c3e-9a56-74bd-80f5-f0e6efe46200'
const answers: Record<string, unknown> = {
  [`/api/v1/findings/${ID}/participants`]: {
    watcher_count: 2,
    names_visible: true,
    watchers: [
      { user_id: 'u2', name: 'Kim Tran' },
      { user_id: 'u3', name: 'Lee Novak' },
    ],
    asset_owners: [{ user_id: 'u4', name: 'Ola Berg', type: 'primary' }],
    me: { user_id: 'u1', state: '' },
  },
  [`/api/v1/findings/${ID}/ticket-links`]: {
    links: [
      {
        id: 'l1',
        key: 'OPS-12',
        url: 'https://tracker.example.com/browse/OPS-12',
        role: 'primary',
        state: 'active',
        source: 'platform',
        last_status: 'To do',
      },
    ],
  },
}
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  get: async (url: string) => answers[url.split('?')[0]] ?? {},
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't-1' } }),
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: () => true, permissions: [], isLoading: false }),
  usePermissionsSafe: () => ({ permissions: [], isLoading: false }),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  useCanMutate: () => true,
}))
vi.mock('@/features/remediation-hub/api/use-remediation-hub', () => ({
  useTasks: () => ({
    data: {
      data: [
        {
          id: 't1',
          title: 'Upgrade the example gateway',
          state: 'in_progress',
          deadline: '2020-01-15T12:00:00Z',
          deadline_source: 'member',
        },
      ],
    },
    isLoading: false,
  }),
}))

import { DetailSectionList } from '@/features/shared/components/detail'
import { FindingTaskBand } from '@/features/remediation-hub/components/finding-task-band'
import { FindingProperties } from '../finding-properties'
import { FindingSlaLateBand } from '../finding-sla-late-band'
import { FindingScannerOutput } from '../overview-tab'

const finding = {
  id: ID,
  title: 'Remote code execution in the VPN login',
  description: '',
  severity: 'critical',
  cvssOwn: 9.8,
  status: 'confirmed',
  source: 'dast',
  toolName: 'nuclei',
  toolVersion: '3.1.0',
  priorityClass: 'P0',
  turn: 'fix',
  slaStatus: 'overdue',
  slaDeadline: '2020-01-15T12:00:00Z',
  slaBasis: {
    policy_name: 'Default',
    policy_scope: 'organization',
    basis: 'priority',
    days: 2,
    kev_cap_days: 0,
    kev_capped: false,
    clock_started_at: '2020-01-13T12:00:00Z',
    clock_reason: 'first_detected',
    restarts: 0,
  },
  assets: [
    {
      id: '01a21c3e-9a56-74bd-80f5-f0e6efe46201',
      type: 'ip_address',
      name: '192.0.2.10',
      criticality: 'critical',
      exposure: 'public',
    },
  ],
  scannerFacts: { networkPort: 443, networkTransport: 'tcp' },
  scannerOutput: {
    text: 'the printed proof',
    updatedAt: '2020-01-14T12:00:00Z',
    truncated: false,
  },
  discoveredAt: '2020-01-13T12:00:00Z',
  lastSeenAt: '2020-01-14T12:00:00Z',
  createdAt: '2020-01-13T12:00:00Z',
  updatedAt: '2020-01-14T12:00:00Z',
  evidence: [],
  remediation: { description: '', steps: [], references: [], progress: 0 },
  relatedFindings: [],
  activities: [],
} as unknown as FindingDetail

const triage = {
  status: 'confirmed',
  severity: 'critical',
  assignee: { id: 'u5', name: 'Sam Rivera' },
} as unknown as FindingTriage

function renderAll() {
  return render(
    <SWRConfig value={{ provider: () => new Map() }}>
      <FindingSlaLateBand finding={finding} />
      <FindingTaskBand findingId={ID} />
      <FindingProperties finding={finding} triage={triage} />
      <DetailSectionList>
        <FindingScannerOutput finding={finding} />
      </DetailSectionList>
    </SWRConfig>
  )
}

/** The value beside a property's label. */
const value = (label: string) =>
  screen.getAllByText(label).find((n) => n.tagName === 'DT')!.nextElementSibling!

describe('What the finding page says', () => {
  beforeEach(() => vi.restoreAllMocks())

  it('keeps every property, with its value beside its label', async () => {
    renderAll()
    await waitFor(() => expect(value('Tickets')).toHaveTextContent('OPS-12'))
    expect(value('Status')).toHaveTextContent(/Confirmed.*Waiting for a fix/)
    expect(value('Severity')).toHaveTextContent(/Critical.*9\.8/)
    expect(value('Priority')).toHaveTextContent('P0')
    expect(value('SLA due')).toHaveTextContent(/Jan 15, 2020.*overdue.*Why this date/)
    expect(value('Assignee')).toHaveTextContent('Sam Rivera')
    expect(value('Watchers')).toHaveTextContent('2')
    expect(within(value('Watchers') as HTMLElement).getAllByRole('button')).toHaveLength(2)
    expect(value('Asset owners')).toHaveTextContent('Ola Berg')
    expect(value('Asset')).toHaveTextContent(/192\.0\.2\.10.*443.*Critical asset.*Public/)
    expect(value('Found by')).toHaveTextContent('nuclei 3.1.0')
    expect(value('First seen')).toHaveTextContent('Jan 13, 2020')
    expect(value('Last seen')).toHaveTextContent('Jan 14, 2020')
    expect(value('Tickets')).toHaveTextContent('Link an existing issue')
    expect(value('ID')).toHaveTextContent('01a21c3e')
  })

  it('says no old turn while the status shown is newer than the finding', () => {
    render(
      <SWRConfig value={{ provider: () => new Map() }}>
        <FindingProperties
          finding={finding}
          triage={{ ...triage, status: 'fix_applied' } as FindingTriage}
        />
      </SWRConfig>
    )
    expect(value('Status')).not.toHaveTextContent('turn')
  })

  it('keeps both bands: how late, the date and the class; the task, its state and its date', () => {
    renderAll()
    expect(screen.getByText(/^SLA breached: \d+\+? days overdue/)).toBeInTheDocument()
    expect(screen.getByText(/^Due Jan 15, 2020\. P0 findings have 2 days/)).toBeInTheDocument()
    const band = within(screen.getByTestId('finding-task-band'))
    expect(band.getByRole('link', { name: 'Upgrade the example gateway' })).toBeInTheDocument()
    expect(band.getByText('In progress')).toBeInTheDocument()
    expect(band.getByText('Overdue since Jan 15, 2020')).toBeInTheDocument()
  })

  it('opens the output from the title row; its source is said before that', () => {
    renderAll()
    const section = screen.getByRole('region', { name: 'Scanner output' })
    expect(section).toHaveTextContent('What the scanner printed as its proof')
    expect(section).toHaveTextContent('from the sighting of')
    const show = within(section).getByRole('button', { name: 'Show output' })
    expect(show.closest('[data-slot="detail-section-title"]')).not.toBeNull()
    expect(show).toHaveAttribute('aria-expanded', 'false')
    expect(screen.getByText('the printed proof')).not.toBeVisible()
    fireEvent.click(show)
    expect(show).toHaveAttribute('aria-expanded', 'true')
    expect(screen.getByText('the printed proof')).toBeVisible()
  })
})
