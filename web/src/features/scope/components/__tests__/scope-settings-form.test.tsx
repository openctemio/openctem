/**
 * Scope policy (RFC-054 §6.3): approvers edit the knobs, everyone else reads
 * them; the values in effect are read-only and nothing turns scope off.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import type { ReactNode } from 'react'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), del: vi.fn() }))
vi.mock('@/lib/api/client', () => api)
const perms = vi.hoisted(() => ({ approve: true }))
vi.mock('@/lib/permissions', async (orig) => {
  const actual = await orig<typeof import('@/lib/permissions')>()
  const has = (p: string | string[]) =>
    ([] as string[]).concat(p).every((x) => x !== actual.Permission.ScopeApprove || perms.approve)
  return {
    ...actual,
    useHasPermission: has,
    usePermissions: () => ({ can: has, isOwner: () => false }),
    Can: ({ children }: { children: ReactNode }) => <>{children}</>,
  }
})
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', name: 'ORG' } }),
}))
vi.mock('@/stores/auth-store', async (orig) => ({
  ...(await orig<typeof import('@/stores/auth-store')>()),
  useUser: () => ({ id: 'me', email: 'me@acme.io', roles: [] }),
}))
const toast = vi.hoisted(() => ({ success: vi.fn(), warning: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const { ScopeSettingsForm, effectiveApprovalsFor, wideningIsGated } =
  await import('../scope-settings-form')

const wrap = (ui: ReactNode) =>
  render(<SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{ui}</SWRConfig>)

const settings = {
  auto_join_discovered: true,
  one_off_targets: 'admins_and_requests',
  one_off_max_days: 7,
  widening_approvals: undefined,
  default_max_tier: 't1',
  effective_widening_approvals: 1,
  admin_count: 3,
  active_proof: 'platform_sensors' as const,
}

beforeEach(() => {
  api.get.mockReset()
  api.post.mockReset()
  api.put.mockReset()
  toast.success.mockReset()
  perms.approve = true
})

describe('ScopeSettingsForm', () => {
  it('is read-only with the reason for a member who sees only part of the assets', () => {
    wrap(<ScopeSettingsForm settings={{ ...settings, change_access: 'none' }} />)
    expect(screen.getByTestId('scope-settings-limited')).toHaveTextContent(
      'Changing the scope settings needs access to all assets.'
    )
    for (const s of screen.getAllByRole('switch')) expect(s).toBeDisabled()
  })

  it('shows what is in effect, read-only, and offers no way to turn scope off', async () => {
    const user = userEvent.setup()
    wrap(<ScopeSettingsForm settings={settings} />)
    expect(screen.getByText('Shared sensors need proof')).toBeInTheDocument()
    expect(screen.getByText('Always on')).toBeInTheDocument()
    // Found assets holds auto-join, confirm-adds-to-scope, the review gate
    // and the hold on provider shared addresses (on by default); Advanced
    // holds the opt-in proof for CI scopes. None of them widens what may be
    // scanned; nothing else toggles.
    let switches = screen.getAllByRole('switch')
    expect(switches).toHaveLength(4)
    expect(switches[0]).toHaveAccessibleName('Add discovered names automatically')
    expect(switches[1]).toHaveAccessibleName('Confirming an asset adds it to scope')
    expect(switches[1]).toBeChecked()
    expect(switches[2]).toHaveAccessibleName('Review discovered assets first')
    expect(switches[2]).not.toBeChecked()
    expect(switches[3]).toHaveAccessibleName('Hold shared provider addresses until answered')
    expect(switches[3]).toBeChecked()
    expect(screen.getByRole('heading', { name: 'Found assets' })).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Limits' })).toBeInTheDocument()
    const advanced = screen.getByRole('button', { name: 'Advanced, 1 option' })
    expect(advanced).toHaveAttribute('aria-expanded', 'false')
    await user.click(advanced)
    expect(advanced).toHaveAttribute('aria-expanded', 'true')
    switches = screen.getAllByRole('switch')
    expect(switches).toHaveLength(5)
    expect(switches[4]).toHaveAccessibleName('Require proof for CI scopes')
    expect(switches[4]).not.toBeChecked()
    expect(screen.queryByText(/disable scope|turn scope off/i)).not.toBeInTheDocument()
  })

  it('lays every value in effect out in the same two columns (figures and words alike)', () => {
    wrap(<ScopeSettingsForm settings={settings} />)
    const first = screen.getByText('Always on').closest('[data-slot="settings-row"]') as HTMLElement
    const rows = Array.from(
      first.parentElement!.querySelectorAll(':scope > [data-slot="settings-row"]')
    )
    expect(rows.length).toBeGreaterThanOrEqual(4)
    const columns = new Set(rows.map((r) => r.className.match(/grid-cols-\[[^\]]+\]/)?.[0]))
    expect(columns.size).toBe(1)
  })

  it('saves the whole policy; the default approval count goes as null', async () => {
    api.put.mockResolvedValue({ ...settings, auto_join_discovered: false })
    const user = userEvent.setup()
    wrap(<ScopeSettingsForm settings={settings} />)
    // Nothing changed: no save bar.
    expect(screen.queryByRole('button', { name: /Save changes/ })).not.toBeInTheDocument()
    await user.click(screen.getByRole('switch', { name: 'Add discovered names automatically' }))
    expect(screen.getByText('1 unsaved change')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /Save changes/ }))
    await waitFor(() =>
      expect(api.put).toHaveBeenCalledWith('/api/v1/scope/settings', {
        auto_join_discovered: false,
        confirm_adds_to_scope: true,
        review_before_inventory: false,
        one_off_targets: 'admins_and_requests',
        one_off_max_days: 7,
        widening_approvals: null,
        default_max_tier: 't1',
        ci_scope_requires_proof: false,
        hold_provider_entries: true,
        max_range_prefix: 16,
      })
    )
  })

  it('opts in to a wider range than the /16 default', async () => {
    api.put.mockResolvedValue({ ...settings, max_range_prefix: 8 })
    // The select list scrolls its option into view (jsdom has no layout).
    Element.prototype.scrollIntoView ??= vi.fn()
    const user = userEvent.setup()
    wrap(<ScopeSettingsForm settings={settings} />)
    await user.click(
      screen.getByRole('combobox', { name: 'Widest range one scan target may name' })
    )
    await user.click(screen.getByRole('option', { name: '/8 (16,777,216 addresses)' }))
    await user.click(screen.getByRole('button', { name: /Save changes/ }))
    await waitFor(() =>
      expect(api.put).toHaveBeenCalledWith(
        '/api/v1/scope/settings',
        expect.objectContaining({ max_range_prefix: 8 })
      )
    )
  })

  it('turns off adding a confirmed asset to scope', async () => {
    api.put.mockResolvedValue({ ...settings, confirm_adds_to_scope: false })
    const user = userEvent.setup()
    wrap(<ScopeSettingsForm settings={settings} />)
    await user.click(screen.getByRole('switch', { name: 'Confirming an asset adds it to scope' }))
    await user.click(screen.getByRole('button', { name: /Save changes/ }))
    await waitFor(() =>
      expect(api.put).toHaveBeenCalledWith(
        '/api/v1/scope/settings',
        expect.objectContaining({ confirm_adds_to_scope: false })
      )
    )
  })

  it('keeps the review gate on request (RFC-054 §15)', async () => {
    api.put.mockResolvedValue({ ...settings, review_before_inventory: true })
    const user = userEvent.setup()
    wrap(<ScopeSettingsForm settings={settings} />)
    await user.click(screen.getByRole('button', { name: /^Advanced/ }))
    await user.click(screen.getByRole('switch', { name: 'Review discovered assets first' }))
    await user.click(screen.getByRole('button', { name: /Save changes/ }))
    await waitFor(() =>
      expect(api.put).toHaveBeenCalledWith(
        '/api/v1/scope/settings',
        expect.objectContaining({ review_before_inventory: true })
      )
    )
  })

  it('sets what unclassified assets get (RFC-054 §16)', async () => {
    Element.prototype.scrollIntoView ??= () => {}
    api.put.mockResolvedValue({ ...settings, unclassified_scans: 'full' })
    const user = userEvent.setup()
    wrap(
      <ScopeSettingsForm
        settings={
          {
            ...settings,
            unclassified_scans: 'low_impact',
            unclassified_scans_effective: 'low_impact',
            not_decided_scans: { own_sensors: 'full', platform_sensors: 'low_impact' },
          } as typeof settings
        }
      />
    )
    await user.click(screen.getByRole('button', { name: /^Advanced/ }))
    const select = screen.getByRole('combobox', { name: 'Scan unclassified assets' })
    expect(select).toHaveTextContent('Low-impact (default)')
    expect(
      screen.getByText(/get low-impact checks: common ports at a low rate/)
    ).toBeInTheDocument()
    await user.click(select)
    await user.click(await screen.findByRole('option', { name: 'Full' }))
    await user.click(screen.getByRole('button', { name: /Save changes/ }))
    await waitFor(() =>
      expect(api.put).toHaveBeenCalledWith(
        '/api/v1/scope/settings',
        expect.objectContaining({ unclassified_scans: 'full' })
      )
    )
  })

  it('says Low-impact works like Full where the server judges every sensor alike', async () => {
    const user = userEvent.setup()
    wrap(
      <ScopeSettingsForm
        settings={
          {
            ...settings,
            unclassified_scans: 'low_impact',
            unclassified_scans_effective: 'low_impact',
            not_decided_scans: { own_sensors: 'full' },
          } as typeof settings
        }
      />
    )
    await user.click(screen.getByRole('button', { name: /^Advanced/ }))
    expect(
      screen.getByText(/On this installation Low-impact works the same as Full\./)
    ).toBeInTheDocument()
    expect(screen.queryByText(/common ports at a low rate/)).not.toBeInTheDocument()
  })

  it('sets what happens to addresses your names resolve to (research/425)', async () => {
    Element.prototype.scrollIntoView ??= () => {}
    api.put.mockResolvedValue({ ...settings, address_auto_add: 'ask' })
    const user = userEvent.setup()
    wrap(
      <ScopeSettingsForm
        settings={
          {
            ...settings,
            address_auto_add: 'auto_strong',
            address_auto_add_effective: 'auto_strong',
          } as typeof settings
        }
      />
    )
    const select = screen.getByRole('combobox', { name: 'Addresses your names resolve to' })
    expect(select).toHaveTextContent('Add automatically (default)')
    expect(screen.getByText(/Shared, CDN and hosting addresses never are/)).toBeInTheDocument()
    await user.click(select)
    await user.click(await screen.findByRole('option', { name: 'Ask for each' }))
    await user.click(screen.getByRole('button', { name: /Save changes/ }))
    await waitFor(() =>
      expect(api.put).toHaveBeenCalledWith(
        '/api/v1/scope/settings',
        expect.objectContaining({ address_auto_add: 'ask' })
      )
    )
  })

  it('says nothing is added automatically while Strict scan approval is in force', () => {
    wrap(
      <ScopeSettingsForm
        settings={
          {
            ...settings,
            address_auto_add: 'auto_strong',
            address_auto_add_effective: 'ask',
          } as typeof settings
        }
      />
    )
    expect(screen.getByText(/^In force now: Ask for each/)).toBeInTheDocument()
  })

  it('says the setting is off while Strict scan approval is in force', () => {
    wrap(
      <ScopeSettingsForm
        settings={
          {
            ...settings,
            unclassified_scans: 'full',
            unclassified_scans_effective: 'off',
          } as typeof settings
        }
      />
    )
    expect(screen.getByText(/^In force now: Off/)).toBeInTheDocument()
  })

  it('turns automatic coverage off (RFC-093)', async () => {
    api.put.mockResolvedValue({ ...settings, auto_coverage: false, auto_coverage_effective: false })
    const user = userEvent.setup()
    wrap(
      <ScopeSettingsForm
        settings={{ ...settings, auto_coverage_effective: true } as typeof settings}
      />
    )
    await user.click(screen.getByRole('button', { name: /^Advanced/ }))
    const sw = screen.getByRole('switch', { name: 'Automatic coverage' })
    expect(sw).toBeChecked()
    await user.click(sw)
    await user.click(screen.getByRole('button', { name: /Save changes/ }))
    await waitFor(() =>
      expect(api.put).toHaveBeenCalledWith(
        '/api/v1/scope/settings',
        expect.objectContaining({ auto_coverage: false })
      )
    )
  })

  it('says automatic coverage waits for the organization under Strict approval', () => {
    wrap(
      <ScopeSettingsForm
        settings={
          {
            ...settings,
            auto_coverage_effective: false,
            approval_policy: { scan_approval: 'strict' },
          } as typeof settings
        }
      />
    )
    expect(
      screen.getByRole('switch', { name: 'Automatic coverage', hidden: true })
    ).not.toBeChecked()
    expect(screen.getByText(/so it is off until you turn it on/)).toBeInTheDocument()
  })

  it('leaves automatic coverage untouched when the API does not report it', async () => {
    api.put.mockResolvedValue(settings)
    const user = userEvent.setup()
    wrap(<ScopeSettingsForm settings={settings} />)
    expect(screen.queryByRole('switch', { name: 'Automatic coverage' })).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /^Advanced/ }))
    await user.click(screen.getByRole('switch', { name: 'Review discovered assets first' }))
    await user.click(screen.getByRole('button', { name: /Save changes/ }))
    await waitFor(() => expect(api.put).toHaveBeenCalled())
    expect(api.put.mock.calls[0][1]).not.toHaveProperty('auto_coverage')
  })

  // Spec: an owner turns path discovery on or off here. The setting is the
  // API's path_discovery; without it in the response nothing is shown or sent.
  it('turns path discovery off', async () => {
    api.put.mockResolvedValue({ ...settings, path_discovery: false })
    const user = userEvent.setup()
    wrap(<ScopeSettingsForm settings={{ ...settings, path_discovery: true } as typeof settings} />)
    await user.click(screen.getByRole('button', { name: /^Advanced/ }))
    const sw = screen.getByRole('switch', { name: 'Path discovery' })
    expect(sw).toBeChecked()
    await user.click(sw)
    await user.click(screen.getByRole('button', { name: /Save changes/ }))
    await waitFor(() =>
      expect(api.put).toHaveBeenCalledWith(
        '/api/v1/scope/settings',
        expect.objectContaining({ path_discovery: false })
      )
    )
  })

  it('shows and sends no path discovery when the API does not report it', async () => {
    api.put.mockResolvedValue(settings)
    const user = userEvent.setup()
    wrap(<ScopeSettingsForm settings={settings} />)
    await user.click(screen.getByRole('button', { name: /^Advanced/ }))
    expect(screen.queryByRole('switch', { name: 'Path discovery' })).not.toBeInTheDocument()
    await user.click(screen.getByRole('switch', { name: 'Review discovered assets first' }))
    await user.click(screen.getByRole('button', { name: /Save changes/ }))
    await waitFor(() => expect(api.put).toHaveBeenCalled())
    expect(api.put.mock.calls[0][1]).not.toHaveProperty('path_discovery')
  })

  it('cannot change path discovery without scope:approve', async () => {
    perms.approve = false
    wrap(<ScopeSettingsForm settings={{ ...settings, path_discovery: true } as typeof settings} />)
    const user = userEvent.setup()
    await user.click(screen.getByRole('button', { name: /^Advanced/ }))
    expect(screen.getByRole('switch', { name: 'Path discovery' })).toBeDisabled()
  })

  it('shows no unclassified setting when the API does not report it', () => {
    wrap(<ScopeSettingsForm settings={settings} />)
    expect(
      screen.queryByRole('combobox', { name: 'Scan unclassified assets' })
    ).not.toBeInTheDocument()
  })

  it('is read-only without scope:approve', () => {
    perms.approve = false
    wrap(<ScopeSettingsForm settings={settings} />)
    expect(screen.queryByRole('button', { name: /Save changes/ })).not.toBeInTheDocument()
    for (const sw of screen.getAllByRole('switch')) expect(sw).toBeDisabled()
  })

  it('never shows a chosen approval count that guards nothing', () => {
    // Scan approval Off: widening applies at once, whatever count is stored.
    wrap(
      <ScopeSettingsForm
        settings={
          {
            ...settings,
            widening_approvals: 2,
            effective_widening_approvals: 0,
            approval_policy: { scan_approval: 'off', entries_need_approval: false },
          } as unknown as typeof settings
        }
      />
    )
    expect(screen.queryByRole('combobox', { name: 'Approvals for widening' })).toBeNull()
    expect(screen.queryByText('Two approvers')).toBeNull()
    expect(screen.getByText('None: changes apply at once')).toBeInTheDocument()
    expect(screen.getByText('Applies at once')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Change in Scan approval' })).toHaveAttribute(
      'href',
      '/settings/scanning/scan-approval'
    )
  })

  it('offers the approval count only under Strict scan approval', () => {
    expect(wideningIsGated({ scan_approval: 'strict' })).toBe(true)
    expect(wideningIsGated({ scan_approval: 'on' })).toBe(false)
    expect(wideningIsGated({ scan_approval: 'off', entries_need_approval: false })).toBe(false)
    expect(wideningIsGated({ scan_approval: 'off', entries_need_approval: true })).toBe(true)
    // An older server without the policy: keep the control.
    expect(wideningIsGated(undefined)).toBe(true)
  })

  it('computes the approvals hint the way the server does', () => {
    expect(effectiveApprovalsFor(null, 1)).toBe(0)
    expect(effectiveApprovalsFor(null, 3)).toBe(1)
    expect(effectiveApprovalsFor(0, 3)).toBe(1) // two or more admins: never 0
    expect(effectiveApprovalsFor(2, 2)).toBe(1) // capped at admins - 1
    expect(effectiveApprovalsFor(2, 5)).toBe(2)
  })
})
