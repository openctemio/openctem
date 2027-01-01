/**
 * A refused target reads the same wherever it comes from (the dry run or a
 * TARGET_OUT_OF_SCOPE error), with the fixes the server offered.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import type { ReactNode } from 'react'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), del: vi.fn() }))
vi.mock('@/lib/api/client', () => api)
const perm = vi.hoisted(() => ({ zones: true }))
vi.mock('@/lib/permissions', async (orig) => {
  const actual = await orig<typeof import('@/lib/permissions')>()
  return {
    ...actual,
    useHasPermission: (p: string) => p !== 'sensors:zones:write' || perm.zones,
    usePermissions: () => ({ can: () => true }),
  }
})
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', name: 'ORG' } }),
}))
const toast = vi.hoisted(() => ({ success: vi.fn(), warning: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast }))
vi.mock('@/hooks/use-display-user', () => ({ useDisplayUser: () => ({ id: 'u-me' }) }))

const { ScopeCheckList, ScopeRefusalPanel, refusedFromError, fixHref, viaText } =
  await import('../scope-check-results')

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const wrap = (ui: ReactNode) =>
  render(<SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{ui}</SWRConfig>)

const ASSET = '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b'

beforeEach(() => {
  api.get
    .mockReset()
    .mockResolvedValue({ one_off_targets: 'admins_and_requests', one_off_max_days: 7 })
  api.post.mockReset()
  toast.success.mockReset()
})

describe('ScopeCheckList', () => {
  it('lists refused targets first with reason and fixes; allowed ones say through what', () => {
    wrap(
      <ScopeCheckList
        showAllowed
        results={[
          {
            target: 'app.acme.io',
            allowed: true,
            via: { kind: 'scope_target', pattern: '*.acme.io', proof: 'asserted' },
          },
          {
            target: 'promo.net',
            allowed: false,
            code: 'no_entry',
            message: 'server text',
            fixes: [
              { action: 'allow_temporarily', pattern: 'promo.net', target_type: 'domain', days: 7 },
              { action: 'add_entry', pattern: '*.promo.net', target_type: 'domain' },
            ],
          },
        ]}
      />
    )
    const rows = screen.getAllByRole('listitem')
    expect(rows[0]).toHaveTextContent('promo.net')
    // In neither list: never "Refused", and no mode is claimed before the
    // server says which one applies.
    expect(rows[0]).toHaveTextContent('Not decided')
    expect(rows[0]).not.toHaveTextContent('light checks')
    expect(rows[0]).not.toHaveTextContent('Not in scope')
    expect(within(rows[0]).queryByLabelText('Refused')).toBeNull()
    expect(within(rows[0]).getByLabelText('Not decided')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Allow for 7 days' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Add to scope' })).toBeInTheDocument()
    expect(rows[1]).toHaveTextContent('Allowed by *.acme.io')
  })

  it('another approver approves a pending entry in place', async () => {
    api.get.mockImplementation(async (url: string) =>
      url === '/api/v1/scope/targets/e1'
        ? {
            id: 'e1',
            pattern: '*.acme.io',
            target_type: 'domain',
            status: 'pending',
            created_by: { id: 'u-other' },
            approvals: [],
            approval: { remaining: 1, eligible_approver_count: 1 },
          }
        : { one_off_targets: 'admins_and_requests', one_off_max_days: 7 }
    )
    api.post.mockResolvedValue({ status: 'active' })
    const onApplied = vi.fn()
    const user = userEvent.setup()
    wrap(
      <ScopeCheckList
        onApplied={onApplied}
        results={[
          {
            target: 'x.acme.io',
            allowed: false,
            code: 'entry_pending',
            rule: { kind: 'scope_target', id: 'e1', pattern: '*.acme.io' },
            fixes: [{ action: 'approve_entry', id: 'e1' }],
          },
        ]}
      />
    )
    expect(screen.getByText(/waiting for approval\. \(\*\.acme\.io\)/)).toBeInTheDocument()
    await user.click(await screen.findByRole('button', { name: 'Approve the entry' }))
    expect(api.post).not.toHaveBeenCalled()
    await user.click(
      within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Approve' })
    )
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/scope/targets/e1/approve', {})
    )
    expect(onApplied).toHaveBeenCalled()
  })

  it('"Allow for 7 days" opens the entry dialog prefilled as a one-off', async () => {
    const user = userEvent.setup()
    wrap(
      <ScopeCheckList
        results={[
          {
            target: 'https://promo.net/landing',
            allowed: false,
            code: 'no_entry',
            fixes: [
              { action: 'allow_temporarily', pattern: 'promo.net', target_type: 'domain', days: 7 },
            ],
          },
        ]}
      />
    )
    await user.click(screen.getByRole('button', { name: 'Allow for 7 days' }))
    expect(await screen.findByDisplayValue('promo.net')).toBeInTheDocument()
    expect(await screen.findByRole('radio', { name: '7 days' })).toHaveAttribute(
      'aria-checked',
      'true'
    )
  })

  it('shows hint-only fixes as text and link fixes as links', () => {
    wrap(
      <ScopeCheckList
        results={[
          {
            target: 'x.acme.io',
            allowed: false,
            code: 'proof_required',
            fixes: [{ action: 'use_tenant_sensor' }],
          },
          {
            target: 'old.acme.io',
            allowed: false,
            code: 'rejected',
            rule: { kind: 'asset', id: ASSET },
            fixes: [{ action: 'review_asset', id: ASSET }],
          },
        ]}
      />
    )
    expect(screen.getByText('Use your own sensor')).not.toHaveAttribute('href')
    expect(screen.getByRole('link', { name: 'Review ownership' })).toHaveAttribute(
      'href',
      `/assets/${ASSET}`
    )
  })
  it.each([
    // Self-hosted: every sensor runs full checks under the low-impact setting.
    [{ own_sensors: 'full' }, 'Not decided: full checks', 'Full checks.'],
    [
      { own_sensors: 'full', platform_sensors: 'low_impact' },
      'Not decided: checks depend on the sensor',
      'Shared platform sensors run light checks only. Your own sensors run full checks.',
    ],
    [{ own_sensors: 'full', platform_sensors: 'full' }, 'Not decided: full checks', 'Full checks.'],
    [
      { own_sensors: 'off', platform_sensors: 'off' },
      'Not decided: watched only',
      'Watched only, never scanned.',
    ],
  ])('a target in neither list says what really happens: %j', async (scans, label, hint) => {
    api.get.mockResolvedValue({
      unclassified_scans: 'low_impact',
      unclassified_scans_effective: 'low_impact',
      not_decided_scans: scans,
    })
    wrap(
      <ScopeCheckList
        results={[{ target: 'new.example.com', allowed: false, code: 'no_entry', fixes: [] }]}
      />
    )
    const row = await screen.findByTestId('scope-check-not-decided')
    await waitFor(() => expect(row).toHaveTextContent(label))
    expect(row).toHaveTextContent(hint)
  })

  it('an allowed target no entry covers is not called private', () => {
    expect(viaText({ kind: 'undecided' })).toBe('Not decided: allowed by your setting')
    expect(viaText({ kind: 'internal' })).toBe('Private target: routed by its scan zone')
  })
})

describe('refusals from errors', () => {
  it('reads details.refused[] of TARGET_OUT_OF_SCOPE and ignores anything else', () => {
    const err = {
      code: 'TARGET_OUT_OF_SCOPE',
      details: {
        refused: [
          { target: 'a.net', code: 'no_entry', message: 'm', fixes: [] },
          { nope: true },
          'junk',
        ],
      },
    }
    expect(refusedFromError(err)).toEqual([
      { target: 'a.net', code: 'no_entry', message: 'm', fixes: [] },
    ])
    expect(refusedFromError(new Error('x'))).toEqual([])
    expect(refusedFromError({ details: { refused: 'x' } })).toEqual([])
  })

  it('never links a rule id that is not an asset id', () => {
    expect(fixHref({ action: 'review_asset' }, { kind: 'asset', id: 'javascript:alert(1)' })).toBe(
      '/attack-surface/review'
    )
    expect(fixHref({ action: 'add_zone' })).toBe('/sensors?tab=zones&new=zone')
    expect(fixHref({ action: 'approve_entry' })).toBeNull()
  })

  it('says where an allowed target authority comes from', () => {
    // Only an active scope entry allows a scan: no other kind is named as
    // the authority.
    expect(viaText({ kind: 'verified_domain', pattern: 'acme.io' })).toBe('Allowed')
    expect(viaText({ kind: 'seed', pattern: 'acme.io' })).toBe('Allowed')
    expect(viaText({ kind: 'internal' })).toBe('Private target: routed by its scan zone')
  })
})

describe('ScopeRefusalPanel: no scan zone', () => {
  const zoneNone = [
    { target: '10.0.0.0/16', code: 'zone_none', fixes: [{ action: 'add_zone' }] },
    { target: '192.168.1.1', code: 'zone_none', fixes: [{ action: 'add_zone' }] },
    { target: 'a.net', code: 'no_entry', fixes: [] },
  ]

  it('offers one step to create a zone with exactly the refused private ranges', async () => {
    perm.zones = true
    const user = userEvent.setup()
    wrap(<ScopeRefusalPanel refused={zoneNone} />)
    await user.click(screen.getByRole('button', { name: 'Create a zone for these ranges' }))
    const ranges = await screen.findByLabelText(/ranges/i, { selector: 'textarea' })
    expect(ranges).toHaveValue('10.0.0.0/16\n192.168.1.1')
  })

  it('offers nothing without sensors:zones:write, or when no refusal is about a zone', () => {
    perm.zones = false
    const { unmount } = wrap(<ScopeRefusalPanel refused={zoneNone} />)
    expect(screen.queryByTestId('refusal-create-zone')).toBeNull()
    unmount()
    perm.zones = true
    wrap(<ScopeRefusalPanel refused={[zoneNone[2]]} />)
    expect(screen.queryByTestId('refusal-create-zone')).toBeNull()
  })
})
