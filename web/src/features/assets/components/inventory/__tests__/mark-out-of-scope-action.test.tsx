/**
 * Triage in bulk (research/124): "Mark out of scope" previews and adds scope
 * exclusions (exact or by rule) or marks the selection not ours, each with
 * an Undo; "Archive" hides it, with an Undo. Nothing shows without the
 * permission each action needs.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { Asset } from '../../../types/asset.types'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), del: vi.fn() }))
vi.mock('@/lib/api/client', () => api)
const perms = vi.hoisted(() => ({ scope: true, assets: true, del: true }))
vi.mock('@/lib/permissions', async (orig) => {
  const actual = await orig<typeof import('@/lib/permissions')>()
  return {
    ...actual,
    useHasPermission: (p: string) =>
      p === actual.Permission.ScopeWrite
        ? perms.scope
        : p === actual.Permission.AssetsWrite
          ? perms.assets
          : p === actual.Permission.ScopeDelete
            ? perms.del
            : true,
  }
})
const toast = vi.hoisted(() => ({ success: vi.fn(), warning: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast }))

const { MarkOutOfScopeAction, ArchiveAssetsAction } = await import('../mark-out-of-scope-action')

const asset = (id: string, name: string) => ({ id, name }) as Asset
const selection = [
  asset('1', 'a.cdn.example.net'),
  asset('2', 'b.cdn.example.net'),
  asset('3', '203.0.113.9'),
]

beforeEach(() => {
  api.post.mockReset()
  toast.success.mockReset()
  toast.error.mockReset()
  toast.warning.mockReset()
  perms.scope = true
  perms.assets = true
  perms.del = true
})

function previewFor(body: { items: { exclusion_type: string; pattern: string }[] }) {
  return {
    items: body.items.map((i) => ({
      ...i,
      matched: i.pattern.startsWith('*.') ? 5 : 1,
      open_findings: i.pattern.startsWith('*.') ? 9 : 2,
      sample: [],
      ...(i.pattern === 'a.cdn.example.net'
        ? { other_names: 1, other_names_sample: ['new.example.net'] }
        : {}),
    })),
  }
}

describe('MarkOutOfScopeAction', () => {
  const created = {
    results: [
      {
        exclusion_type: 'domain',
        pattern: 'a.cdn.example.net',
        result: 'created',
        status: 'active',
        id: 'x1',
      },
      {
        exclusion_type: 'domain',
        pattern: 'b.cdn.example.net',
        result: 'exists',
        status: 'active',
        id: 'x0',
      },
      {
        exclusion_type: 'ip_address',
        pattern: '203.0.113.9',
        result: 'created',
        status: 'active',
        id: 'x2',
      },
    ],
    created: 2,
    existing: 1,
    refused: 0,
  }

  it('marks exactly these not ours: exclusions of that kind plus the decision, with the findings it closes, and one undo for both', async () => {
    api.post.mockImplementation(async (url: string, body: never) => {
      if (url.endsWith('/bulk/preview')) return previewFor(body)
      if (url.endsWith('/exclusions/bulk')) return created
      if (url.endsWith('/candidates/decisions'))
        return { decided: [{ asset_id: '1' }, { asset_id: '2' }], not_found: [] }
      return {}
    })
    const onDone = vi.fn()
    render(<MarkOutOfScopeAction selected={selection} onDone={onDone} />)
    await userEvent.click(screen.getByRole('button', { name: 'Mark out of scope' }))
    expect(screen.getByText('Mark 3 out of scope')).toBeInTheDocument()
    await waitFor(() =>
      expect(screen.getByTestId('oos-preview-total')).toHaveTextContent('match 3 assets')
    )
    expect(
      screen.getByText(/Also leaves out 1 more known by this name: new\.example\.net/)
    ).toBeInTheDocument()
    expect(screen.getByTestId('oos-effects-findings')).toHaveTextContent('6 open findings close')
    await userEvent.type(screen.getByLabelText('Reason (optional)'), 'Sold')
    await userEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    await waitFor(() => expect(onDone).toHaveBeenCalled())
    const create = api.post.mock.calls.find(([u]) => u === '/api/v1/scope/exclusions/bulk')
    expect(create?.[1]).toEqual({
      items: [
        { exclusion_type: 'domain', pattern: 'a.cdn.example.net' },
        { exclusion_type: 'domain', pattern: 'b.cdn.example.net' },
        { exclusion_type: 'ip_address', pattern: '203.0.113.9' },
      ],
      reason: 'Sold',
      kind: 'not_ours',
    })
    expect(api.post).toHaveBeenCalledWith('/api/v1/easm/candidates/decisions', {
      asset_ids: ['1', '2', '3'],
      state: 'rejected',
    })
    // Undo deletes only what this batch created and forgets the decision.
    const [, opts] = toast.success.mock.calls[0]
    opts.action.onClick()
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/scope/exclusions/bulk/delete', {
        exclusion_ids: ['x1', 'x2'],
      })
    )
    expect(api.post).toHaveBeenCalledWith('/api/v1/easm/candidates/decisions', {
      asset_ids: ['1', '2'],
      state: 'automatic',
    })
  })

  // docs/specs/out-of-scope-waiting.md: a request is never shown as done.
  it('waits for approval: says so, that scans can still reach it, and who can approve', async () => {
    perms.del = false
    api.post.mockImplementation(async (url: string, body: never) => {
      if (url.endsWith('/bulk/preview')) return previewFor(body)
      if (url.endsWith('/exclusions/bulk'))
        return {
          results: [
            {
              exclusion_type: 'domain',
              pattern: 'a.cdn.example.net',
              result: 'created',
              status: 'pending',
              id: 'x1',
            },
            {
              exclusion_type: 'domain',
              pattern: 'b.cdn.example.net',
              result: 'exists',
              status: 'inactive',
              id: 'x0',
            },
            {
              exclusion_type: 'ip_address',
              pattern: '203.0.113.9',
              result: 'exists',
              status: 'active',
              id: 'x2',
            },
          ],
          created: 1,
          existing: 2,
          refused: 0,
          approval: { eligible_approver_count: 1, eligible_approvers: [{ name: 'Alex Example' }] },
        }
      if (url.endsWith('/candidates/decisions'))
        return { decided: [{ asset_id: '1' }, { asset_id: '2' }], not_found: [] }
      return {}
    })
    const onDone = vi.fn()
    render(<MarkOutOfScopeAction selected={selection} onDone={onDone} />)
    await userEvent.click(screen.getByRole('button', { name: 'Mark out of scope' }))
    await userEvent.click(screen.getByRole('radio', { name: /Do not scan/ }))
    await userEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    await waitFor(() => expect(onDone).toHaveBeenCalled())
    expect(toast.success).not.toHaveBeenCalled()
    const [message, opts] = toast.warning.mock.calls[0]
    expect(message).toBe(
      'Not in effect yet: 1 entry waits for approval. 1 already out of scope. 1 already on the list but not in effect'
    )
    expect(opts.description).toContain('Scans can still reach it until somebody approves.')
    expect(opts.description).toContain('Can approve: Alex Example.')
    expect(opts.description).toContain('change that on the Scope page.')
    expect(opts.description).toContain('To withdraw the request, ask an administrator.')

    // Marked not ours one by one as well: the scan gate leaves those out, so
    // the notice must not say that scans still reach them.
    toast.warning.mockReset()
    await userEvent.click(screen.getByRole('button', { name: 'Mark out of scope' }))
    await userEvent.click(screen.getByRole('radio', { name: /Not ours/ }))
    await userEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    await waitFor(() => expect(toast.warning).toHaveBeenCalled())
    const { description } = toast.warning.mock.calls[0][1]
    expect(description).toContain('2 marked not ours: no new active scan starts on them.')
    expect(description).not.toContain('Scans can still reach it')
  })

  it('critical, P0 or KEV findings: the confirm is required and sent; do not scan needs none', async () => {
    api.post.mockImplementation(async (url: string, body: never) => {
      if (url.endsWith('/bulk/preview')) {
        const p = previewFor(body)
        return { items: p.items.map((i) => ({ ...i, critical_findings: 1 })) }
      }
      if (url.endsWith('/exclusions/bulk')) return created
      if (url.endsWith('/candidates/decisions')) return { decided: [], not_found: [] }
      return {}
    })
    const onDone = vi.fn()
    render(<MarkOutOfScopeAction selected={selection} onDone={onDone} />)
    await userEvent.click(screen.getByRole('button', { name: 'Mark out of scope' }))
    await waitFor(() => expect(screen.getByTestId('oos-critical')).toHaveTextContent('3 of them'))
    expect(screen.getByTestId('oos-effects-tickets')).toHaveTextContent('Jira issue gets a comment')
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeDisabled()
    await userEvent.click(screen.getByLabelText(/Do not scan/))
    expect(screen.queryByTestId('oos-critical')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeEnabled()
    await userEvent.click(screen.getByLabelText(/Not ours/))
    await userEvent.click(screen.getByTestId('oos-critical-confirm'))
    await userEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    await waitFor(() => expect(onDone).toHaveBeenCalled())
    const create = api.post.mock.calls.find(([u]) => u === '/api/v1/scope/exclusions/bulk')
    expect(create?.[1]).toMatchObject({ kind: 'not_ours', confirm_critical: true })
  })

  it('a 409 for critical findings found after the preview asks for the confirm instead of failing', async () => {
    let refused = false
    api.post.mockImplementation(async (url: string, body: never) => {
      if (url.endsWith('/bulk/preview')) return previewFor(body)
      if (url.endsWith('/exclusions/bulk')) {
        if (!refused) {
          refused = true
          throw Object.assign(new Error('closes critical'), {
            code: 'EXCLUSION_CLOSES_CRITICAL_FINDINGS',
            details: { critical_findings: 4 },
          })
        }
        return created
      }
      if (url.endsWith('/candidates/decisions')) return { decided: [], not_found: [] }
      return {}
    })
    const onDone = vi.fn()
    render(<MarkOutOfScopeAction selected={selection} onDone={onDone} />)
    await userEvent.click(screen.getByRole('button', { name: 'Mark out of scope' }))
    await waitFor(() =>
      expect(screen.getByTestId('oos-preview-total')).toHaveTextContent('match 3 assets')
    )
    await userEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    await waitFor(() => expect(screen.getByTestId('oos-critical')).toHaveTextContent('4 of them'))
    expect(toast.error).not.toHaveBeenCalled()
    expect(onDone).not.toHaveBeenCalled()
    await userEvent.click(screen.getByTestId('oos-critical-confirm'))
    await userEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    await waitFor(() => expect(onDone).toHaveBeenCalled())
    const calls = api.post.mock.calls.filter(([u]) => u === '/api/v1/scope/exclusions/bulk')
    expect(calls[1]?.[1]).toMatchObject({ confirm_critical: true })
  })

  it('limited data access: the rule option is off for closing kinds, with the reason, and back on for do not scan', async () => {
    api.post.mockImplementation(async (url: string, body: never) => {
      const p = previewFor(body)
      return {
        items: p.items.map((i) => ({
          ...i,
          closing_needs_full_access: /[*/]/.test(i.pattern),
        })),
      }
    })
    render(<MarkOutOfScopeAction selected={selection} />)
    await userEvent.click(screen.getByRole('button', { name: 'Mark out of scope' }))
    await waitFor(() => expect(screen.getByTestId('oos-rule-blocked')).toBeInTheDocument())
    expect(screen.getByTestId('oos-rule-blocked')).toHaveTextContent('limited data access')
    expect(screen.getByLabelText(/By rule/)).toBeDisabled()
    await userEvent.click(screen.getByLabelText(/Do not scan/))
    expect(screen.queryByTestId('oos-rule-blocked')).not.toBeInTheDocument()
    expect(screen.getByLabelText(/By rule/)).toBeEnabled()
  })

  it('says before saving which ones wait for approval, and only where findings would close', async () => {
    api.post.mockImplementation(async (url: string, body: never) =>
      url.endsWith('/bulk/preview')
        ? {
            items: previewFor(body).items.map((i) => ({
              ...i,
              closing_waits: true,
              hidden_address: true,
            })),
          }
        : created
    )
    render(<MarkOutOfScopeAction selected={selection} />)
    await userEvent.click(screen.getByRole('button', { name: 'Mark out of scope' }))
    await waitFor(() =>
      expect(screen.getByTestId('oos-waits')).toHaveTextContent(
        'Someone with access to all assets has to approve'
      )
    )
    expect(screen.getByTestId('oos-waits')).toHaveTextContent(
      'At least one also covers an address you cannot see.'
    )
    await userEvent.click(screen.getByLabelText(/Do not scan/))
    expect(screen.queryByTestId('oos-waits')).not.toBeInTheDocument()
  })

  it('do not scan keeps findings open and records no decision', async () => {
    api.post.mockImplementation(async (url: string, body: never) =>
      url.endsWith('/bulk/preview') ? previewFor(body) : created
    )
    render(<MarkOutOfScopeAction selected={selection} />)
    await userEvent.click(screen.getByRole('button', { name: 'Mark out of scope' }))
    await userEvent.click(screen.getByLabelText(/Do not scan/))
    expect(screen.getByTestId('oos-effects-findings')).toHaveTextContent(
      'Their findings stay open.'
    )
    await userEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith(
        '/api/v1/scope/exclusions/bulk',
        expect.objectContaining({ kind: 'do_not_scan' })
      )
    )
    expect(api.post.mock.calls.some(([u]) => u === '/api/v1/easm/candidates/decisions')).toBe(false)
  })

  it('an end date only pauses scanning: findings stay open and expires_at is sent', async () => {
    api.post.mockImplementation(async (url: string, body: never) =>
      url.endsWith('/bulk/preview') ? previewFor(body) : created
    )
    render(<MarkOutOfScopeAction selected={selection} />)
    await userEvent.click(screen.getByRole('button', { name: 'Mark out of scope' }))
    await userEvent.click(screen.getByLabelText('Until'))
    expect(screen.getByTestId('oos-effects-findings')).toHaveTextContent(
      'Their findings stay open.'
    )
    await userEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    await waitFor(() => {
      const create = api.post.mock.calls.find(([u]) => u === '/api/v1/scope/exclusions/bulk')
      expect(create?.[1]).toMatchObject({ kind: 'not_ours', expires_at: expect.any(String) })
    })
    expect(api.post.mock.calls.some(([u]) => u === '/api/v1/easm/candidates/decisions')).toBe(false)
  })

  it('undo sends every created id, in chunks', async () => {
    const many = Array.from({ length: 150 }, (_, i) => ({
      exclusion_type: 'domain',
      pattern: `h${i}.example.net`,
      result: 'created',
      id: `id${i}`,
    }))
    api.post.mockImplementation(async (url: string, body: never) => {
      if (url.endsWith('/bulk/preview')) return previewFor(body)
      if (url.endsWith('/exclusions/bulk'))
        return { results: many, created: 150, existing: 0, refused: 0 }
      return { decided: [], not_found: [] }
    })
    render(<MarkOutOfScopeAction selected={selection} />)
    await userEvent.click(screen.getByRole('button', { name: 'Mark out of scope' }))
    await userEvent.click(screen.getByLabelText(/Retired/))
    await userEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    await waitFor(() => expect(toast.success).toHaveBeenCalled())
    const [, opts] = toast.success.mock.calls[0]
    opts.action.onClick()
    await waitFor(() => {
      const deletes = api.post.mock.calls.filter(
        ([u]) => u === '/api/v1/scope/exclusions/bulk/delete'
      )
      expect(
        deletes.map(([, b]) => (b as { exclusion_ids: string[] }).exclusion_ids.length)
      ).toEqual([100, 50])
    })
  })

  it('without scope:delete there is no undo, and the toast says who can re-include', async () => {
    perms.del = false
    api.post.mockImplementation(async (url: string, body: never) =>
      url.endsWith('/bulk/preview') ? previewFor(body) : created
    )
    render(<MarkOutOfScopeAction selected={selection} />)
    await userEvent.click(screen.getByRole('button', { name: 'Mark out of scope' }))
    await userEvent.click(screen.getByLabelText(/Do not scan/))
    await userEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    await waitFor(() => expect(toast.success).toHaveBeenCalled())
    const [, opts] = toast.success.mock.calls[0]
    expect(opts.action).toBeUndefined()
    expect(opts.description).toMatch(/ask an administrator/)
  })

  it('offers rules: the parent domain and the /24', async () => {
    api.post.mockImplementation(async (url: string, body: never) =>
      url.endsWith('/bulk/preview')
        ? previewFor(body)
        : { results: [], created: 0, existing: 0, refused: 0 }
    )
    render(<MarkOutOfScopeAction selected={selection} />)
    await userEvent.click(screen.getByRole('button', { name: 'Mark out of scope' }))
    await userEvent.click(screen.getByLabelText(/By rule/))
    const list = screen.getByTestId('oos-rule-list')
    expect(list).toHaveTextContent('*.cdn.example.net')
    expect(list).toHaveTextContent('covers 2 selected')
    expect(list).toHaveTextContent('203.0.113.0/24')
    // No rule is chosen until a person picks it.
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeDisabled()
    for (const box of screen.getAllByRole('checkbox')) await userEvent.click(box)
    await userEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/scope/exclusions/bulk', {
        items: [
          { exclusion_type: 'domain', pattern: '*.cdn.example.net' },
          { exclusion_type: 'cidr', pattern: '203.0.113.0/24' },
        ],
        kind: 'not_ours',
      })
    )
    // A rule is never the per-asset decision.
    expect(api.post.mock.calls.some(([u]) => u === '/api/v1/easm/candidates/decisions')).toBe(false)
  })

  it('marks not ours, and Undo forgets the decision', async () => {
    perms.scope = false
    api.post.mockResolvedValue({
      decided: [{ asset_id: '1' }, { asset_id: '2' }],
      not_found: ['3'],
    })
    render(<MarkOutOfScopeAction selected={selection} />)
    await userEvent.click(screen.getByRole('button', { name: 'Mark out of scope' }))
    expect(screen.queryByText('Do not scan')).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Mark not ours' }))
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/easm/candidates/decisions', {
        asset_ids: ['1', '2', '3'],
        state: 'rejected',
      })
    )
    const [, opts] = toast.success.mock.calls[0]
    opts.action.onClick()
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/easm/candidates/decisions', {
        asset_ids: ['1', '2'],
        state: 'automatic',
      })
    )
  })

  it('shows nothing without scope:write and assets:write', () => {
    perms.scope = false
    perms.assets = false
    render(<MarkOutOfScopeAction selected={selection} />)
    expect(screen.queryByRole('button', { name: 'Mark out of scope' })).not.toBeInTheDocument()
  })
})

describe('ArchiveAssetsAction', () => {
  it('archives with an undo that restores', async () => {
    api.post.mockResolvedValue({ updated: 3, failed: 0 })
    render(<ArchiveAssetsAction selected={selection} />)
    await userEvent.click(screen.getByRole('button', { name: 'Archive' }))
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/assets/bulk/status', {
        asset_ids: ['1', '2', '3'],
        status: 'archived',
      })
    )
    const [, opts] = toast.success.mock.calls[0]
    opts.action.onClick()
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/assets/bulk/status', {
        asset_ids: ['1', '2', '3'],
        status: 'active',
      })
    )
  })

  it('shows nothing without assets:write', () => {
    perms.assets = false
    render(<ArchiveAssetsAction selected={selection} />)
    expect(screen.queryByRole('button', { name: 'Archive' })).not.toBeInTheDocument()
  })
})
