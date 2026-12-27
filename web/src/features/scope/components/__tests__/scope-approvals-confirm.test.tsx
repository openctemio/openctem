/**
 * Approving scope changes asks first: a single change names its pattern, a
 * selection names the count and lists the patterns, and nothing is sent
 * before the confirmation.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'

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
vi.mock('../scope-attestations', () => ({ ScopeAttestations: () => null }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), warning: vi.fn(), error: vi.fn() } }))

const { ScopeApprovals } = await import('../scope-approvals')

const entry = (id: string, pattern: string) => ({
  id,
  pattern,
  target_type: 'domain',
  status: 'pending',
  max_tier: 't1',
  created_by: { id: 'u-other', name: 'Other' },
  created_at: `2026-10-0${id.slice(1)}T00:00:00Z`,
  approvals: [],
  approvals_required: 1,
})

beforeEach(() => {
  api.post.mockReset().mockResolvedValue({})
  api.get.mockReset().mockImplementation((url: string) => {
    if (url.includes('/scope/targets'))
      return Promise.resolve({
        data: [entry('e1', 'a.example.com'), entry('e2', 'b.example.com')],
        total: 2,
      })
    if (url.includes('/scope/exclusions')) return Promise.resolve({ data: [], total: 0 })
    return Promise.resolve({})
  })
})

const wrap = () =>
  render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
      <ScopeApprovals />
    </SWRConfig>
  )

describe('scope approvals confirmation', () => {
  it('a single Approve names the pattern and sends nothing until confirmed', async () => {
    wrap()
    await userEvent.click(await screen.findByRole('button', { name: 'Approve a.example.com' }))
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('Approve the change to a.example.com?')
    expect(api.post).not.toHaveBeenCalled()
    await userEvent.click(within(dialog).getByRole('button', { name: 'Approve change' }))
    await waitFor(() => expect(api.post).toHaveBeenCalledTimes(1))
  })

  it('Approve selected counts the changes and lists them', async () => {
    wrap()
    await userEvent.click(
      await screen.findByRole('checkbox', { name: 'Select all rows on this page' })
    )
    await userEvent.click(screen.getByRole('button', { name: 'Approve' }))
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('Approve 2 scope changes?')
    expect(within(dialog).getByText('a.example.com')).toBeInTheDocument()
    expect(within(dialog).getByText('b.example.com')).toBeInTheDocument()
    expect(api.post).not.toHaveBeenCalled()
    await userEvent.click(within(dialog).getByRole('button', { name: 'Approve 2 changes' }))
    await waitFor(() => expect(api.post).toHaveBeenCalledTimes(2))
  })

  it('Reject on a selection asks once, lists the changes and sends one call each', async () => {
    wrap()
    await userEvent.click(await screen.findByRole('checkbox', { name: 'Select a.example.com' }))
    await userEvent.click(screen.getByRole('checkbox', { name: 'Select b.example.com' }))
    await userEvent.click(screen.getByRole('button', { name: 'Reject' }))
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('Reject 2 scope changes?')
    expect(within(dialog).getByText('a.example.com')).toBeInTheDocument()
    expect(api.post).not.toHaveBeenCalled()
    await userEvent.click(within(dialog).getByRole('button', { name: 'Reject 2 changes' }))
    await waitFor(() => expect(api.post).toHaveBeenCalledTimes(2))
    expect(api.post).toHaveBeenCalledWith(
      expect.stringContaining('/scope/targets/e1/'),
      expect.anything()
    )
  })

  it('an approval that closes critical findings shows how many before it counts', async () => {
    api.get.mockImplementation((url: string) =>
      Promise.resolve(
        url.includes('/scope/exclusions')
          ? {
              data: [
                { ...entry('e3', 'c.example.com'), exclusion_type: 'domain', kind: 'not_ours' },
              ],
              total: 1,
            }
          : { data: [], total: 0 }
      )
    )
    api.post.mockRejectedValueOnce(
      Object.assign(new Error('refused'), {
        code: 'EXCLUSION_CLOSES_CRITICAL_FINDINGS',
        statusCode: 409,
        details: { critical_findings: 4 },
      })
    )
    wrap()
    await userEvent.click(await screen.findByRole('button', { name: 'Approve c.example.com' }))
    await userEvent.click(await screen.findByRole('button', { name: 'Approve change' }))
    const dialog = await screen.findByRole('alertdialog', { name: /Put c.example.com out/ })
    expect(dialog).toHaveTextContent('This closes 4 open critical')
    await userEvent.click(within(dialog).getByRole('checkbox'))
    await userEvent.click(within(dialog).getByRole('button', { name: 'Put out of scope' }))
    await waitFor(() =>
      expect(api.post).toHaveBeenLastCalledWith(expect.stringContaining('/exclusions/e3/approve'), {
        confirm_critical: true,
      })
    )
  })

  it('a failed read says so with Retry, never "No changes wait for approval"', async () => {
    api.get.mockImplementation((url: string) =>
      url.includes('/scope/targets')
        ? Promise.reject(new Error('boom'))
        : Promise.resolve({ data: [], total: 0 })
    )
    wrap()
    expect(await screen.findByRole('button', { name: /Retry/ })).toBeInTheDocument()
    expect(screen.queryByText('No changes wait for approval')).toBeNull()
  })

  it('shows one row per change in the shared table, not a card list', async () => {
    wrap()
    const table = await screen.findByRole('table', { name: 'Changes waiting for approval' })
    expect(within(table).getAllByRole('row')).toHaveLength(3) // header + 2
    expect(screen.queryByRole('listitem')).toBeNull()
  })
})
