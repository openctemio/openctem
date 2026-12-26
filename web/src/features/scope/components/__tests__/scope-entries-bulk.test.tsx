/**
 * Changing several scope entries at once: every change shows its impact on
 * scans first (nothing is sent before the confirmation), runs as one batch
 * request, lists the entries that did not change with the server's reason,
 * and the CSV export is formula-safe. Entry names from data never show a
 * " · " separator.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), del: vi.fn() }))
vi.mock('@/lib/api/client', () => api)
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', name: 'ORG' } }),
}))
vi.mock('@/lib/swr-mutate', () => ({ mutate: vi.fn() }))
const toast = vi.hoisted(() => ({ success: vi.fn(), warning: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast }))

const { ScopeBulkDialog, impactText, scopeEntriesCsv } = await import('../scope-entries-bulk')
const { authorizedByText, plainName } = await import('../../lib/scope-entry')

const fill = (_k: string, fb: string, v?: Record<string, string | number>) =>
  fb
    .replace(
      /\{(\w+), plural, one \{([^}]*)\} other \{([^}]*)\}\}/g,
      (_m, k: string, one: string, other: string) =>
        (Number(v?.[k]) === 1 ? one : other).replace('#', String(v?.[k] ?? ''))
    )
    .replace(/\{(\w+)\}/g, (_m, k: string) => String(v?.[k] ?? ''))

const rows = [
  { id: 'a', pattern: '*.app.example.com', target_type: 'domain', status: 'active' },
  { id: 'b', pattern: '203.0.113.0/24', target_type: 'cidr', status: 'active' },
]

beforeEach(() => {
  api.post.mockReset()
  toast.success.mockReset()
})

describe('impactText', () => {
  it('says what the change does to scans', () => {
    expect(impactText(fill, { assets_leaving: 37 }, 'deactivate')).toBe(
      'Removes 37 assets from scans.'
    )
    expect(impactText(fill, { assets_entering: 0 }, 'activate')).toBe('Adds no assets to scans.')
    expect(impactText(fill, { unknown: true }, 'delete')).toBe(
      'Too many assets to count right now.'
    )
    expect(impactText(fill, undefined, 'delete')).toBeUndefined()
  })
})

describe('scopeEntriesCsv', () => {
  it('keeps a formula out of a spreadsheet', () => {
    const csv = scopeEntriesCsv([{ pattern: '=cmd()', target_type: 'domain', status: 'active' }])
    expect(csv.split('\n')[1].startsWith("'=cmd()")).toBe(true)
  })
})

describe('names from data', () => {
  it('reads a stored " · " as a comma', () => {
    expect(plainName('payments \u00b7 acme-org')).toBe('payments, acme-org')
    expect(
      authorizedByText({ origin: 'ci_trust', managed_by: [{ trust_name: 'web \u00b7 org' }] })
    ).toBe('CI/CD connection web, org')
  })
})

describe('ScopeBulkDialog', () => {
  it('previews the impact, then sends one batch and reports what did not change', async () => {
    api.post.mockImplementation((url: string) => {
      if (url.endsWith('/targets/bulk/preview')) return Promise.resolve({ assets_leaving: 37 })
      return Promise.resolve({
        batch_id: 'x',
        action: 'deactivate',
        affected: 1,
        failed: 1,
        results: [
          { id: 'a', ok: true, status: 'inactive' },
          { id: 'b', ok: false, code: 'FORBIDDEN', message: 'Access denied' },
        ],
      })
    })
    const onDone = vi.fn()
    render(
      <ScopeBulkDialog
        pending={{ kind: 'deactivate', rows }}
        needsApproval={false}
        onClose={vi.fn()}
        onDone={onDone}
      />
    )
    expect(await screen.findByText('Removes 37 assets from scans.')).toBeInTheDocument()
    // Only the preview was sent so far.
    expect(api.post).toHaveBeenCalledTimes(1)
    expect(api.post).toHaveBeenCalledWith('/api/v1/scope/targets/bulk/preview', {
      action: 'deactivate',
      target_ids: ['a', 'b'],
    })
    await userEvent.click(screen.getByTestId('scope-bulk-confirm'))
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/scope/targets/bulk/actions', {
        action: 'deactivate',
        target_ids: ['a', 'b'],
      })
    )
    expect(await screen.findByText('1 changed, 1 not changed.')).toBeInTheDocument()
    expect(screen.getByText('203.0.113.0/24')).toBeInTheDocument()
    expect(onDone).not.toHaveBeenCalled()
  })

  it('names the count on delete and says a widening change asks once', async () => {
    api.post.mockResolvedValue({ assets_entering: 3 })
    const { unmount } = render(
      <ScopeBulkDialog
        pending={{ kind: 'delete', rows }}
        needsApproval
        onClose={vi.fn()}
        onDone={vi.fn()}
      />
    )
    expect(screen.getByTestId('scope-bulk-confirm')).toHaveTextContent('Delete 2 entries')
    unmount()
    render(
      <ScopeBulkDialog
        pending={{ kind: 'activate', rows }}
        needsApproval
        onClose={vi.fn()}
        onDone={vi.fn()}
      />
    )
    expect(await screen.findByText('Adds 3 assets to scans.')).toBeInTheDocument()
    expect(screen.getByTestId('scope-bulk-widening')).toHaveTextContent('wait for approval')
  })

  it('asks for the tags before it can apply', async () => {
    render(
      <ScopeBulkDialog
        pending={{ kind: 'add_tags', rows }}
        needsApproval={false}
        onClose={vi.fn()}
        onDone={vi.fn()}
      />
    )
    expect(screen.getByTestId('scope-bulk-confirm')).toBeDisabled()
    await userEvent.type(screen.getByLabelText('Tags'), 'web, prod')
    api.post.mockResolvedValue({ affected: 2, failed: 0, results: [] })
    await userEvent.click(screen.getByTestId('scope-bulk-confirm'))
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/scope/targets/bulk/actions', {
        action: 'add_tags',
        target_ids: ['a', 'b'],
        tags: ['web', 'prod'],
      })
    )
    expect(api.post).not.toHaveBeenCalledWith(
      '/api/v1/scope/targets/bulk/preview',
      expect.anything()
    )
  })
})
