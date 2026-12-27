import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import type { AssetAttribution } from '../../lib/attribution'

const state = vi.hoisted(() => ({
  attribution: undefined as AssetAttribution | undefined,
  error: undefined as Error | undefined,
  decide: vi.fn(),
  mutate: vi.fn(),
  perms: [] as string[],
  requested: undefined as string | null | undefined,
}))

vi.mock('../../hooks/use-asset-attribution', () => ({
  useAssetAttribution: (id: string | null) => ({
    attribution: ((state.requested = id), state.attribution),
    error: state.error,
    isLoading: false,
    mutate: state.mutate,
  }),
  useDecideAttribution: () => ({ decide: state.decide, saving: false }),
}))

vi.mock('@/lib/permissions', async (orig) => {
  const actual = await orig<typeof import('@/lib/permissions')>()
  return { ...actual, usePermissions: () => ({ can: (p: string) => state.perms.includes(p) }) }
})

// The dialogs have their own tests; here only whether they are offered.
vi.mock('../inventory/mark-out-of-scope-action', () => ({
  MarkOutOfScopeAction: () => <button type="button">Mark out of scope</button>,
}))
vi.mock('@/features/scope/components/scope-entry-dialog', () => ({
  ScopeEntryDialog: ({ open }: { open: boolean }) => (open ? <div role="dialog">entry</div> : null),
}))
vi.mock('@/features/scans/components/scan-assets-dialog', () => ({
  ScanAssetsDialog: ({ open }: { open: boolean }) => (open ? <div role="dialog">scan</div> : null),
}))

// The Tenable.sc button decides itself whether a connector exists (its own test).
vi.mock('@/features/integrations/components/scanners/tenable-scan-now', () => ({
  TenableScanNowButton: ({ label, assetIds }: { label: string; assetIds: string[] }) => (
    <button type="button" data-asset-ids={assetIds.join(',')}>
      {label}
    </button>
  ),
}))

const registryState = vi.hoisted(() => ({ scannable: ['host'] as string[] }))
vi.mock('@/features/asset-types', async (orig) => {
  const actual = await orig<typeof import('@/features/asset-types')>()
  return {
    ...actual,
    useAssetTypeRegistry: () => ({
      registry: {
        types: [
          { type: 'subdomain', scannable_by: registryState.scannable },
          { type: 'ip_address', scannable_by: registryState.scannable },
          { type: 'host', scannable_by: registryState.scannable },
          { type: 'repository', scannable_by: registryState.scannable },
          { type: 'credential', scannable_by: [] },
        ],
      },
    }),
  }
})

import { AssetScanningSection } from '../asset-scanning-section'

const SUBDOMAIN = { id: 'a1', name: 'portal.example.com', type: 'subdomain' as const }
const ALL = ['attack_surface:scope:write', 'assets:write', 'scans:write', 'scans:execute']

function attribution(overrides: Partial<AssetAttribution>): AssetAttribution {
  return {
    state: 'discovered',
    confidence: 80,
    recorded: true,
    human_decided: false,
    active_checks_allowed: true,
    evidence: [],
    scope_status: 'in_scope',
    covered_by: { kind: 'scope_target', pattern: '*.example.com' },
    ...overrides,
  }
}

beforeEach(() => {
  state.attribution = undefined
  state.error = undefined
  state.perms = []
  state.decide.mockReset()
  state.mutate.mockReset()
})

describe('AssetScanningSection', () => {
  it('in scope: says what covers it and offers Scan now', async () => {
    state.attribution = attribution({})
    state.perms = ALL
    render(<AssetScanningSection asset={SUBDOMAIN} />)
    expect(screen.getByText('In scope through the scope entry *.example.com.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Scan now' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Add to scope' })).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Scan now' }))
    expect(await screen.findByRole('dialog')).toHaveTextContent('scan')
  })

  it('discovered and uncovered: passive only, Add to scope and Mark out of scope, no Scan now', () => {
    state.attribution = attribution({
      active_checks_allowed: false,
      active_checks_blocked_by: 'discovered',
      blocked_code: 'no_entry',
      scope_status: 'out_of_scope',
      covered_by: undefined,
    })
    state.perms = ALL
    render(<AssetScanningSection asset={SUBDOMAIN} />)
    expect(screen.getByText(/passive only/i)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Add to scope' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Mark out of scope' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Scan now' })).not.toBeInTheDocument()
  })

  it('left out by a former name: says which one and links to the exclusion', () => {
    const excluded = {
      active_checks_allowed: false,
      active_checks_blocked_by: 'excluded' as never,
      blocked_code: 'excluded',
      scope_status: 'excluded',
      covered_by: undefined,
    }
    state.attribution = attribution({
      ...excluded,
      excluded_by: {
        kind: 'exclusion',
        id: 'x1',
        pattern: 'old.example.com',
        other_name: 'former',
        known_as: 'old.example.com',
      },
    })
    const { unmount } = render(<AssetScanningSection asset={SUBDOMAIN} />)
    expect(
      screen.getByText(
        'Not scanned: it was named old.example.com before, and old.example.com is excluded'
      )
    ).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Exclusion old.example.com' })).toHaveAttribute(
      'href',
      '/scope?view=out'
    )
    unmount()

    // For a reader who may not see the exclusion.
    state.attribution = attribution({
      ...excluded,
      excluded_by: { kind: 'exclusion', other_name: 'former' },
    })
    render(<AssetScanningSection asset={SUBDOMAIN} />)
    expect(
      screen.getByText('Not scanned: another name of this asset is excluded')
    ).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: /Exclusion/ })).toBeNull()
  })

  it('wildcard-only: a person confirms, then scans may reach it', async () => {
    state.attribution = attribution({
      active_checks_allowed: false,
      active_checks_blocked_by: 'wildcard_only',
      blocked_code: 'wildcard_only',
    })
    state.perms = ALL
    state.decide.mockResolvedValue(attribution({ state: 'confirmed' }))
    render(<AssetScanningSection asset={SUBDOMAIN} />)
    fireEvent.click(screen.getByRole('button', { name: 'Confirm and allow scanning' }))
    await waitFor(() => expect(state.decide).toHaveBeenCalledWith('confirmed'))
  })

  it('offers no action without the permissions (the API stays the authority)', () => {
    state.attribution = attribution({
      active_checks_allowed: false,
      blocked_code: 'wildcard_only',
      scope_status: 'out_of_scope',
      covered_by: undefined,
    })
    state.perms = ['assets:read']
    render(<AssetScanningSection asset={SUBDOMAIN} />)
    expect(screen.queryByRole('button')).not.toBeInTheDocument()
  })

  it('scans:write alone is not enough to scan (scans:execute too)', () => {
    state.attribution = attribution({})
    state.perms = ['scans:write']
    render(<AssetScanningSection asset={SUBDOMAIN} />)
    expect(screen.queryByRole('button', { name: 'Scan now' })).not.toBeInTheDocument()
  })

  it('an excluded or rejected asset is not offered Mark out of scope again', () => {
    state.attribution = attribution({ active_checks_allowed: false, blocked_code: 'excluded' })
    state.perms = ALL
    const { rerender } = render(<AssetScanningSection asset={SUBDOMAIN} />)
    expect(screen.queryByRole('button', { name: 'Mark out of scope' })).not.toBeInTheDocument()
    state.attribution = attribution({ state: 'rejected', active_checks_allowed: false })
    rerender(<AssetScanningSection asset={SUBDOMAIN} />)
    expect(screen.queryByRole('button', { name: 'Mark out of scope' })).not.toBeInTheDocument()
  })

  it('an exclusion vetoes an ownership answer that allows scans: no Scan now, the reason is said', () => {
    state.attribution = attribution({ active_checks_allowed: true, scope_status: 'excluded' })
    state.perms = ALL
    const { rerender } = render(<AssetScanningSection asset={SUBDOMAIN} />)
    expect(screen.queryByRole('button', { name: 'Scan now' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Mark out of scope' })).not.toBeInTheDocument()
    expect(screen.getByText('An active scope exclusion covers this target.')).toBeInTheDocument()
    // The same when only the row's triage knows it.
    state.attribution = attribution({})
    rerender(
      <AssetScanningSection
        asset={{ ...SUBDOMAIN, triage: { scopeStatus: 'excluded' } as never }}
      />
    )
    expect(screen.queryByRole('button', { name: 'Scan now' })).not.toBeInTheDocument()
  })

  it('a type without a scan target (repository) gets no Scan now', () => {
    state.attribution = attribution({ scope_status: 'not_applicable' })
    state.perms = ALL
    render(
      <AssetScanningSection
        asset={{ id: 'r1', name: 'github.com/x/y', type: 'repository' as const }}
      />
    )
    expect(screen.queryByRole('button', { name: 'Scan now' })).not.toBeInTheDocument()
  })

  it('an IP address or host is offered Scan with Tenable.sc with scans:write', () => {
    state.attribution = attribution({})
    state.perms = ['scans:write']
    for (const type of ['ip_address', 'host'] as const) {
      const { unmount } = render(
        <AssetScanningSection asset={{ id: 'h1', name: '192.0.2.10', type }} />
      )
      const button = screen.getByRole('button', { name: 'Scan with Tenable.sc' })
      expect(button).toHaveAttribute('data-asset-ids', 'h1')
      unmount()
    }
  })

  it('no Tenable.sc action for other types or without scans:write', () => {
    state.attribution = attribution({})
    state.perms = ALL
    const { unmount } = render(<AssetScanningSection asset={SUBDOMAIN} />)
    expect(screen.queryByRole('button', { name: 'Scan with Tenable.sc' })).not.toBeInTheDocument()
    unmount()
    state.perms = ['assets:read']
    render(<AssetScanningSection asset={{ id: 'h1', name: '192.0.2.10', type: 'ip_address' }} />)
    expect(screen.queryByRole('button', { name: 'Scan with Tenable.sc' })).not.toBeInTheDocument()
  })

  it('renders nothing without an answer', () => {
    const { container } = render(<AssetScanningSection asset={SUBDOMAIN} />)
    expect(container).toBeEmptyDOMElement()
  })

  it('a failed request shows an error with retry instead of vanishing', () => {
    state.error = new Error('boom')
    render(<AssetScanningSection asset={SUBDOMAIN} />)
    fireEvent.click(screen.getByRole('button', { name: /retry/i }))
    expect(state.mutate).toHaveBeenCalled()
  })
})

describe('AssetScanningSection for a type scans do not reach', () => {
  it('says it does not apply and never asks for the attribution', () => {
    state.attribution = undefined
    state.error = new Error('Asset not found')
    render(<AssetScanningSection asset={{ id: 'c1', name: 'leak', type: 'credential' as never }} />)
    expect(screen.getByText(/do not apply/)).toBeInTheDocument()
    expect(screen.queryByText(/Asset not found/)).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Retry/ })).not.toBeInTheDocument()
    expect(state.requested).toBeNull()
  })

  it('still asks for a type scans reach', () => {
    render(<AssetScanningSection asset={SUBDOMAIN} />)
    expect(state.requested).toBe('a1')
  })
})
