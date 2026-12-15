/** The feeds are run by the platform: an organization sees their status and no controls that would fail. */
import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import { CompactSyncStatus, SyncStatusManager } from '../sync-status-manager'
import type { SyncStatus } from '@/lib/api/threatintel-types'

const row = (over: Partial<SyncStatus>) =>
  ({
    source: 'kev',
    enabled: true,
    last_sync_status: 'success',
    records_synced: 10,
    ...over,
  }) as unknown as SyncStatus

describe('SyncStatusManager', () => {
  it('has no Sync now button and no on/off switch, and says who runs the feeds', () => {
    render(<SyncStatusManager statuses={[row({}), row({ source: 'epss', enabled: false })]} />)
    expect(screen.queryByRole('button', { name: /sync now/i })).toBeNull()
    expect(screen.queryByRole('switch')).toBeNull()
    expect(
      screen.getByText(/The platform keeps these threat-intelligence feeds up to date/)
    ).toBeTruthy()
    // A feed that is off says so, as text.
    expect(screen.getByText('Off')).toBeTruthy()
  })

  it('names feeds in words, not by their key', () => {
    render(
      <SyncStatusManager
        statuses={[
          row({ source: 'ghsa' }),
          row({ source: 'advisory_cards' }),
          row({ source: 'program_feed' }),
        ]}
      />
    )
    expect(screen.getByText('GitHub advisories')).toBeTruthy()
    expect(screen.getByText('Advisory cards')).toBeTruthy()
    expect(screen.getByText('Program feed')).toBeTruthy()
    expect(screen.queryByText('advisory_cards')).toBeNull()
  })

  it('says overdue for a next import in the past', () => {
    render(
      <SyncStatusManager
        statuses={[row({ next_sync_at: new Date(Date.now() - 3 * 86400000).toISOString() })]}
      />
    )
    expect(screen.getByText('Next import: overdue')).toBeTruthy()
  })
})

// UX-125: the page header names the failing feed and links to it, with the
// time of that failure.
describe('CompactSyncStatus', () => {
  it('names the failing feed and links to the feeds tab', () => {
    render(
      <CompactSyncStatus
        statuses={[
          row({ source: 'kev', last_sync_at: new Date().toISOString() }),
          row({ source: 'osv', last_sync_status: 'failed' }),
        ]}
      />
    )
    const link = screen.getByTestId('sync-failed-link')
    expect(link).toHaveTextContent('Sync failed: OSV')
    expect(link).toHaveAttribute('href', '/threat-intel?tab=sync')
  })
})
