/**
 * The add dialog says how many known assets one new entry brings into scans,
 * asked once typing pauses; an empty field and a pasted list ask nothing here.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import type { ReactNode } from 'react'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), del: vi.fn() }))
vi.mock('@/lib/api/client', () => api)
const perms = vi.hoisted(() => ({ approve: true, approveExclusions: true }))
vi.mock('@/lib/permissions', async (orig) => {
  const actual = await orig<typeof import('@/lib/permissions')>()
  return {
    ...actual,
    useHasPermission: (p: string) =>
      p === actual.Permission.ScopeApprove
        ? perms.approve
        : p === actual.Permission.ScopeExclusionsApprove
          ? perms.approveExclusions
          : true,
    usePermissions: () => ({ can: () => true, isOwner: () => false }),
  }
})
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', name: 'ORG' } }),
}))
vi.mock('@/hooks/use-display-user', () => ({ useDisplayUser: () => ({ id: 'u-me' }) }))

const { ScopeEntryDialog } = await import('../scope-entry-dialog')

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const baseSettings = {
  one_off_targets: 'admins_and_requests',
  one_off_max_days: 7,
  default_max_tier: 't1',
  effective_widening_approvals: 1,
  admin_count: 2,
  active_proof: 'off',
}
const open = { ...baseSettings, approval_policy: { entries_need_approval: false } }

const wrap = (ui: ReactNode) =>
  render(<SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{ui}</SWRConfig>)

const toast = vi.hoisted(() => ({ success: vi.fn(), warning: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast }))

function serve() {
  api.get.mockImplementation(async (url: string) => {
    if (url.startsWith('/api/v1/easm/verified-domains')) return { data: [] }
    return open
  })
}

beforeEach(() => {
  api.get.mockReset()
  api.post.mockReset()
  serve()
})

describe('ScopeEntryDialog impact', () => {
  it('says how many known assets the entry brings into scans, once typing pauses', async () => {
    api.post.mockResolvedValue({ would_confirm: 0, assets_entering: 42 })
    const user = userEvent.setup()
    wrap(<ScopeEntryDialog open onOpenChange={vi.fn()} />)
    await user.type(await screen.findByLabelText('What'), '*.example.com')
    expect(await screen.findByTestId('entry-impact', {}, { timeout: 3000 })).toHaveTextContent(
      'Brings 42 known assets into scans.'
    )
    // Asked when typing pauses, not once per keystroke; the last ask is the
    // whole value.
    const previews = api.post.mock.calls.filter(([url]) => url === '/api/v1/scope/targets/preview')
    expect(previews.length).toBeGreaterThan(0)
    expect(previews.length).toBeLessThan('*.example.com'.length)
    expect(previews.at(-1)?.[1]).toMatchObject({ target_type: 'domain' })
  })

  it('says before saving that the entry waits for approval', async () => {
    api.post.mockResolvedValue({ would_confirm: 0, needs_full_access: true })
    const user = userEvent.setup()
    wrap(<ScopeEntryDialog open onOpenChange={vi.fn()} />)
    await user.type(await screen.findByLabelText('What'), '*.example.com')
    expect(
      await screen.findByText(
        /Waits for approval by someone with access to all assets/,
        undefined,
        { timeout: 3000 }
      )
    ).toBeInTheDocument()
  })

  it('says before saving that the entry finds no further names', async () => {
    api.post.mockResolvedValue({ would_confirm: 0, discovery_left_off: true })
    const user = userEvent.setup()
    wrap(<ScopeEntryDialog open onOpenChange={vi.fn()} />)
    await user.type(await screen.findByLabelText('What'), 'app.example.com')
    expect(
      await screen.findByTestId('entry-discovery-off', {}, { timeout: 3000 })
    ).toHaveTextContent('Finds no further names. Ask an administrator to turn it on.')
    expect(screen.queryByText(/Waits for approval by someone/)).not.toBeInTheDocument()
  })

  it('says nothing when the count is absent (never a guessed zero)', async () => {
    api.post.mockResolvedValue({ would_confirm: 0 })
    const user = userEvent.setup()
    wrap(<ScopeEntryDialog open onOpenChange={vi.fn()} />)
    await user.type(await screen.findByLabelText('What'), 'app.example.com')
    await waitFor(
      () =>
        expect(api.post).toHaveBeenCalledWith('/api/v1/scope/targets/preview', expect.anything()),
      { timeout: 3000 }
    )
    expect(screen.queryByTestId('entry-impact')).toBeNull()
  })

  it('says when no known asset is added', async () => {
    api.post.mockResolvedValue({ would_confirm: 0, assets_entering: 0 })
    const user = userEvent.setup()
    wrap(<ScopeEntryDialog open onOpenChange={vi.fn()} />)
    await user.type(await screen.findByLabelText('What'), '203.0.113.7')
    expect(await screen.findByTestId('entry-impact', {}, { timeout: 3000 })).toHaveTextContent(
      'No known asset is added now.'
    )
  })

  it('asks nothing while the field is empty', async () => {
    wrap(<ScopeEntryDialog open onOpenChange={vi.fn()} />)
    await screen.findByLabelText('What')
    await new Promise((r) => setTimeout(r, 900))
    expect(api.post).not.toHaveBeenCalled()
  })

  it('asks nothing for a pasted list', async () => {
    const user = userEvent.setup()
    wrap(<ScopeEntryDialog open onOpenChange={vi.fn()} />)
    // Pasted in one change: the first name alone never stands in the field.
    await user.click(await screen.findByLabelText('What'))
    await user.paste('a.example.com b.example.com')
    await new Promise((r) => setTimeout(r, 900))
    expect(api.post).not.toHaveBeenCalledWith('/api/v1/scope/targets/preview', expect.anything())
  })
})
