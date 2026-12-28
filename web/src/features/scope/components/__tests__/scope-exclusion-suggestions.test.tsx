/**
 * Putting something out of scope may start from what a person already
 * marked as not ours: Use fills the pattern, the kind and a reason; nothing
 * is sent until the person saves it.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import type { ReactNode } from 'react'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), del: vi.fn() }))
vi.mock('@/lib/api/client', () => api)
vi.mock('@/lib/permissions', async (orig) => {
  const actual = await orig<typeof import('@/lib/permissions')>()
  return {
    ...actual,
    useHasPermission: () => true,
    usePermissions: () => ({ can: () => true, isOwner: () => false }),
  }
})
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', name: 'ORG' } }),
}))
vi.mock('@/hooks/use-display-user', () => ({ useDisplayUser: () => ({ id: 'u-me' }) }))
const toast = vi.hoisted(() => ({ success: vi.fn(), warning: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast }))
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const { ScopeExclusionDialog } = await import('../scope-exclusion-dialog')

const wrap = (ui: ReactNode) =>
  render(<SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{ui}</SWRConfig>)

beforeEach(() => {
  api.get.mockReset()
  api.post.mockReset()
  toast.success.mockReset()
  toast.warning.mockReset()
  api.get.mockImplementation(async (url: string) => {
    if (url === '/api/v1/rule-suggestions/scope-exclusion')
      return {
        kind: 'scope-exclusion',
        suggestions: [
          {
            id: 'data.notOurs.partner.example.org',
            source: 'data',
            tighten: false,
            text: 'scopeExclusion.notOurs',
            params: { name: 'partner.example.org' },
            rule: { pattern: 'partner.example.org', kind: 'not_ours' },
          },
        ],
      }
    return { approval_policy: { entries_need_approval: false } }
  })
  api.post.mockResolvedValue({ status: 'active' })
})

describe('ScopeExclusionDialog suggestions', () => {
  it('Use fills the pattern, the kind and the reason; saving sends them', async () => {
    const user = userEvent.setup()
    wrap(<ScopeExclusionDialog open onOpenChange={() => {}} />)
    await user.click(
      await screen.findByRole('button', {
        name: 'Use: partner.example.org is not ours: you marked it so in the asset list',
      })
    )
    expect(screen.getByLabelText('What')).toHaveValue('partner.example.org')
    expect(screen.getByLabelText(/Reason/)).toHaveValue('Marked as not ours in the asset list.')
    expect(api.post).not.toHaveBeenCalled()
    await user.click(screen.getByRole('button', { name: /exclusion|out of scope/i }))
    await waitFor(() => expect(api.post).toHaveBeenCalledTimes(1))
    expect(api.post.mock.calls[0][1]).toMatchObject({
      pattern: 'partner.example.org',
      kind: 'not_ours',
      reason: 'Marked as not ours in the asset list.',
    })
  })

  it('a prefilled exclusion reads no suggestions', async () => {
    wrap(
      <ScopeExclusionDialog
        open
        onOpenChange={() => {}}
        initial={{ pattern: '*.example.net', kind: 'retired' }}
      />
    )
    await waitFor(() => expect(api.get).toHaveBeenCalled())
    expect(api.get).not.toHaveBeenCalledWith('/api/v1/rule-suggestions/scope-exclusion')
  })
})

describe('ScopeExclusionDialog, URL of a whole site', () => {
  const type = async (value: string) => {
    const user = userEvent.setup()
    wrap(<ScopeExclusionDialog open onOpenChange={() => {}} />)
    await user.type(screen.getByLabelText('What'), value)
  }

  it('says before saving how many more targets web tools leave out', async () => {
    api.post.mockResolvedValue({ items: [{ whole_site: true, site_targets: 3 }] })
    await type('https://app.example.com')
    expect(await screen.findByTestId('exclusion-site-targets')).toHaveTextContent(
      'Web tools leave out the whole host, including 3 other targets.'
    )
    expect(api.post).toHaveBeenLastCalledWith('/api/v1/scope/exclusions/bulk/preview', {
      items: [{ exclusion_type: 'url', pattern: 'https://app.example.com' }],
    })
  })

  it('says nothing for a path', async () => {
    api.post.mockResolvedValue({ items: [{ site_targets: 0 }] })
    await type('https://app.example.com/admin')
    await waitFor(() => expect(api.post).toHaveBeenCalled())
    expect(screen.queryByTestId('exclusion-site-targets')).toBeNull()
  })
})

describe('ScopeExclusionDialog, waiting for approval', () => {
  it('says it is not out of scope yet, that scans can still reach it, and who can approve', async () => {
    api.post.mockResolvedValue({
      status: 'pending',
      approval: {
        eligible_approver_count: 5,
        eligible_approvers: ['Ann', 'Ben', 'Cam', 'Dan', 'Eve'].map((name) => ({ name })),
      },
    })
    const user = userEvent.setup()
    wrap(
      <ScopeExclusionDialog
        open
        onOpenChange={() => {}}
        initial={{ pattern: 'shop.example.org', kind: 'do_not_scan', reason: 'Fragile' }}
      />
    )
    await user.click(screen.getByRole('button', { name: /exclusion|out of scope/i }))
    await waitFor(() => expect(toast.warning).toHaveBeenCalled())
    expect(toast.warning).toHaveBeenCalledWith('Not in effect yet: shop.example.org', {
      description:
        'Scans can still reach it until somebody approves. Can approve: Ann, Ben, Cam and 2 more.',
    })
    expect(toast.success).not.toHaveBeenCalled()
  })
})
