/**
 * Scope page parts (research/53 W1/W3): the In scope and Out of scope lists
 * ask for the right statuses (pending ones live on Approvals); Approvals
 * shows entries and exclusions together, never lets the requester approve,
 * and approves several at once; a new exclusion needs a reason.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import type { ReactNode } from 'react'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), del: vi.fn() }))
vi.mock('@/lib/api/client', () => api)
const perms = vi.hoisted(() => ({ approve: true }))
vi.mock('@/lib/permissions', async (orig) => {
  const actual = await orig<typeof import('@/lib/permissions')>()
  const has = (p: string | string[]) =>
    ([] as string[])
      .concat(p)
      .every(
        (x) =>
          (x !== actual.Permission.ScopeApprove &&
            x !== actual.Permission.ScopeExclusionsApprove) ||
          perms.approve
      )
  return {
    ...actual,
    useHasPermission: has,
    usePermissions: () => ({ can: has }),
    Can: ({ children }: { children: ReactNode }) => <>{children}</>,
  }
})
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', name: 'ORG' } }),
}))
vi.mock('@/hooks/use-display-user', () => ({
  useDisplayUser: () => ({ id: 'me', name: 'Me', email: 'me@acme.io' }),
}))
vi.mock('@/features/organization/api/use-members', () => ({
  useMembers: () => ({ members: [], isLoading: false }),
}))
const nav = vi.hoisted(() => ({ push: vi.fn() }))
vi.mock('next/navigation', async (orig) => ({
  ...(await orig<typeof import('next/navigation')>()),
  useRouter: () => ({ push: nav.push, replace: vi.fn(), prefetch: vi.fn() }),
}))
const toast = vi.hoisted(() => ({ success: vi.fn(), warning: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const { ScopeApprovals, approveBlocker, approversText } = await import('../scope-approvals')
const { ScopeEntriesTable } = await import('../scope-entries-table')
const { attestationsDue } = await import('../scope-attestations')
const { ScopeExclusionDialog, daysFromNow } = await import('../scope-exclusion-dialog')

const wrap = (ui: ReactNode) =>
  render(<SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{ui}</SWRConfig>)

const pendingEntry = {
  id: 'e1',
  pattern: '*.globex.io',
  target_type: 'domain',
  covers: 'domain_and_subdomains',
  status: 'pending',
  created_by: { kind: 'user', id: 'someone' },
  created_at: '2026-10-07T10:00:00Z',
  approvals: [],
  approvals_required: 1,
  reason: 'dev env',
}
const mine = {
  ...pendingEntry,
  id: 'e2',
  pattern: 'mine.net',
  covers: 'name',
  created_by: { kind: 'user', id: 'me' },
}
const pendingExclusion = {
  id: 'x1',
  pattern: 'pay.acme.io',
  exclusion_type: 'domain',
  status: 'pending',
  created_by: { kind: 'user', id: 'someone' },
  created_at: '2026-10-07T09:00:00Z',
  reason: 'PCI',
}

beforeEach(() => {
  api.get.mockReset()
  api.post.mockReset()
  toast.success.mockReset()
  perms.approve = true
})

function routeGets(entries: unknown[], exclusions: unknown[], entriesNeedApproval?: boolean) {
  api.get.mockImplementation((url: string) =>
    Promise.resolve(
      url.includes('/scope/settings')
        ? {
            effective_widening_approvals: entriesNeedApproval === false ? 0 : 1,
            one_off_max_days: 7,
            ...(entriesNeedApproval === undefined
              ? {}
              : { approval_policy: { entries_need_approval: entriesNeedApproval } }),
          }
        : url.includes('/scope/exclusions')
          ? { total: exclusions.length, data: exclusions }
          : { total: entries.length, data: entries }
    )
  )
}

/**
 * A row action: its own button when it is the row menu's only item, else an
 * item of the row's More (the shared ActionMenu draws a lone item as a button).
 */
async function rowAction(user: ReturnType<typeof userEvent.setup>, pattern: string, name: RegExp) {
  const lone = screen.queryByRole('button', { name })
  if (lone) return user.click(lone)
  await user.click(await screen.findByRole('button', { name: `Actions for ${pattern}` }))
  return user.click(await screen.findByRole('menuitem', { name }))
}

describe('Approvals', () => {
  it('lists pending entries and exclusions, oldest first, and keeps the requester from approving', async () => {
    routeGets([pendingEntry, mine], [pendingExclusion])
    wrap(<ScopeApprovals />)
    const table = await screen.findByRole('table', { name: 'Changes waiting for approval' })
    const rows = within(table).getAllByRole('row').slice(1)
    expect(rows[0]).toHaveTextContent('pay.acme.io')
    expect(rows[0]).toHaveTextContent('Puts out of scope')
    const mineItem = screen.getByText('mine.net').closest('tr')!
    // The four-eyes rule: no decision on your own request, and the reason.
    expect(within(mineItem).queryByRole('button', { name: /^Approve/ })).toBeNull()
    expect(within(mineItem).getByText('Your request')).toBeInTheDocument()
    expect(mineItem).toHaveTextContent(/another approver must approve it/)
    expect(api.get).toHaveBeenCalledWith(
      expect.stringContaining('/api/v1/scope/targets?statuses=pending')
    )
    expect(api.get).toHaveBeenCalledWith(
      expect.stringContaining('/api/v1/scope/exclusions?statuses=pending')
    )
  })

  it('approves every selected change through its own route', async () => {
    routeGets([pendingEntry], [pendingExclusion])
    api.post.mockResolvedValue({ status: 'active' })
    const user = userEvent.setup()
    wrap(<ScopeApprovals />)
    await user.click(await screen.findByLabelText('Select all rows on this page'))
    await user.click(screen.getByRole('button', { name: 'Approve' }))
    expect(api.post).not.toHaveBeenCalled()
    const dialog = await screen.findByRole('alertdialog')
    await user.click(within(dialog).getByRole('button', { name: 'Approve 2 changes' }))
    await waitFor(() => {
      expect(api.post).toHaveBeenCalledWith('/api/v1/scope/targets/e1/approve', {})
      expect(api.post).toHaveBeenCalledWith('/api/v1/scope/exclusions/x1/approve', {})
    })
    expect(toast.success).toHaveBeenCalledWith('2 changes approved')
  })

  it("asks before rejecting someone else's change", async () => {
    routeGets([pendingEntry], [])
    api.post.mockResolvedValue({ status: 'rejected' })
    const user = userEvent.setup()
    wrap(<ScopeApprovals />)
    const item = (await screen.findByText('*.globex.io')).closest('tr')!
    await user.click(within(item).getByRole('button', { name: /Reject/ }))
    expect(api.post).not.toHaveBeenCalled()
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('Reject the change to *.globex.io?')
    await user.click(within(dialog).getByRole('button', { name: 'Reject' }))
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith(
        expect.stringContaining('/scope/targets/e1/'),
        expect.anything()
      )
    )
  })

  it('names who can approve, or counts them when names are hidden', () => {
    expect(
      approversText({
        ...pendingEntry,
        approval: {
          remaining: 1,
          eligible_approver_count: 2,
          eligible_approvers: [
            { kind: 'user', id: 'a', name: 'Adam' },
            { kind: 'user', id: 'c', name: 'Carla' },
          ],
          self_approval_available: false,
        },
      })
    ).toBe('Needs 1 more approval. Can approve: Adam, Carla.')
    expect(
      approversText({
        ...pendingEntry,
        approval: { remaining: 2, eligible_approver_count: 3, self_approval_available: false },
      })
    ).toBe('Needs 2 more approvals. 3 members can approve it.')
    expect(
      approversText({
        ...pendingEntry,
        approval: {
          remaining: 1,
          eligible_approver_count: 1,
          needs_full_access: true,
          self_approval_available: false,
        },
      })
    ).toBe(
      'Needs 1 more approval. The approver needs access to all assets. 1 member can approve it.'
    )
    expect(
      approversText({
        ...pendingEntry,
        approval: { remaining: 1, eligible_approver_count: 0, self_approval_available: true },
      })
    ).toMatch(/Nobody else in your organization can approve it/)
    expect(approversText(pendingEntry)).toBeNull()
  })

  it('reminds the approvers', async () => {
    routeGets(
      [
        {
          ...mine,
          approval: { remaining: 1, eligible_approver_count: 1, self_approval_available: false },
        },
      ],
      []
    )
    api.post.mockResolvedValue({ reminded: 1, can_remind_at: '2026-10-09T12:00:00Z' })
    const user = userEvent.setup()
    wrap(<ScopeApprovals />)
    await screen.findByRole('table', { name: 'Changes waiting for approval' })
    await rowAction(user, 'mine.net', /Remind approvers/)
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/scope/targets/e2/remind', {})
    )
    expect(toast.success).toHaveBeenCalledWith('Reminded 1 approver')
  })

  it('lets the only owner approve their own entry with a reason alone (the re-verification is the shared dialog)', async () => {
    routeGets(
      [
        {
          ...mine,
          max_tier: 't2',
          approval: { remaining: 1, eligible_approver_count: 0, self_approval_available: true },
        },
      ],
      []
    )
    api.post.mockResolvedValue({ status: 'active' })
    const user = userEvent.setup()
    wrap(<ScopeApprovals />)
    await screen.findByRole('table', { name: 'Changes waiting for approval' })
    expect(screen.queryByRole('button', { name: /Remind approvers/ })).not.toBeInTheDocument()
    await rowAction(user, 'mine.net', /Approve as the only owner/)
    const dialog = await screen.findByRole('dialog')
    await user.type(within(dialog).getByLabelText(/without a second person/), 'single owner')
    expect(within(dialog).queryByLabelText(/authenticator app/)).toBeNull()
    await user.click(within(dialog).getByRole('button', { name: /^Approve$/ }))
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/scope/targets/e2/self-approve', {
        reason: 'single owner',
      })
    )
  })

  it('asks to keep an intrusive (T2) entry whose confirmation is due', async () => {
    const t2 = {
      ...pendingEntry,
      id: 't2',
      pattern: 'pentest.acme.io',
      status: 'active',
      max_tier: 't2',
      attestation: { requested_at: '2026-10-01T00:00:00Z', downgrade_at: '2026-10-15T00:00:00Z' },
    }
    expect(attestationsDue([t2, { ...t2, id: 'x', attestation: {} }, pendingEntry])).toHaveLength(1)
    routeGets([t2], [])
    api.post.mockResolvedValue({ ...t2, attestation: {} })
    const user = userEvent.setup()
    wrap(<ScopeApprovals />)
    await user.click(await screen.findByRole('button', { name: /Keep T2/ }))
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/scope/targets/t2/attest', {})
    )
  })

  it('says why approval is blocked', () => {
    const c = { kind: 'entry' as const, id: 'e1', item: pendingEntry }
    expect(approveBlocker(c, 'me', { entries: false, exclusions: true })).toMatch(
      /Only a scope approver/
    )
    expect(approveBlocker(c, 'other', { entries: true, exclusions: true })).toBeNull()
    expect(
      approveBlocker(
        { ...c, item: { ...pendingEntry, approvals: [{ user_id: 'other' }] } },
        'other',
        {
          entries: true,
          exclusions: true,
        }
      )
    ).toMatch(/already approved/)
  })
})

describe('In scope list', () => {
  it('asks for every live entry, pending ones too (never invisible)', async () => {
    routeGets([], [])
    wrap(
      <ScopeEntriesTable
        query={{ search: '', kind: 'all', status: 'all', page: 1, perPage: 20 }}
        searchInput=""
        onSearchInput={() => {}}
        onKindChange={() => {}}
        onStatusChange={() => {}}
        onPagination={() => {}}
        emptyAction={<p>onboarding</p>}
      />
    )
    expect(await screen.findByText('onboarding')).toBeInTheDocument()
    expect(api.get).toHaveBeenCalledWith(
      '/api/v1/scope/targets?statuses=active%2Cpending%2Cexpired%2Cinactive&page=1&per_page=20&include=status_counts'
    )
  })

  it('a kind filter matches older stored types too', async () => {
    routeGets([], [])
    wrap(
      <ScopeEntriesTable
        query={{ search: '', kind: 'domain', status: 'active', page: 1, perPage: 20 }}
        searchInput=""
        onSearchInput={() => {}}
        onKindChange={() => {}}
        onStatusChange={() => {}}
        onPagination={() => {}}
      />
    )
    await waitFor(() =>
      expect(api.get).toHaveBeenCalledWith(
        expect.stringContaining(
          'types=domain%2Csubdomain%2Cemail_domain%2Ccertificate&statuses=active'
        )
      )
    )
  })
})

describe('An entry a CI/CD connection manages', () => {
  const managed = {
    id: 'r1',
    pattern: 'git.example.com/shop/demo',
    target_type: 'repository',
    status: 'active',
    origin: 'ci_trust',
    created_by: { kind: 'user', id: 'someone', name: 'Someone' },
    created_at: '2026-10-07T10:00:00Z',
    managed_by: [{ trust_config_id: 'c1', trust_name: 'example-ci' }],
  }
  const show = (entry: unknown) => {
    routeGets([entry], [])
    return wrap(
      <ScopeEntriesTable
        query={{ search: '', kind: 'all', status: 'all', page: 1, perPage: 20 }}
        searchInput=""
        onSearchInput={() => {}}
        onKindChange={() => {}}
        onStatusChange={() => {}}
        onPagination={() => {}}
      />
    )
  }
  const count = (text: string, needle: string) => text.split(needle).length - 1

  it('says its path and its connection once', async () => {
    show(managed)
    const evidence = await screen.findByTestId('scope-ci-evidence')
    expect(evidence).toHaveTextContent(/^No verified .+ yet$/)
    const text = evidence.closest('tr')?.textContent ?? ''
    expect(count(text, 'git.example.com/shop/demo')).toBe(1)
    expect(count(text, 'example-ci')).toBe(1)
    expect(text).not.toContain('Covers')
  })

  it('leads to its own connection', async () => {
    const user = userEvent.setup()
    show(managed)
    await screen.findByTestId('scope-ci-evidence')
    await rowAction(user, managed.pattern, /Open its CI\/CD connection/)
    expect(nav.push).toHaveBeenLastCalledWith(
      '/ci-cd?tab=connections&connection=c1&connection_tab=newRepos'
    )
  })

  it('offers each connection when several manage it', async () => {
    const user = userEvent.setup()
    show({
      ...managed,
      managed_by: [...managed.managed_by, { trust_config_id: 'c2', trust_name: 'second' }],
    })
    await screen.findByTestId('scope-ci-evidence')
    await rowAction(user, managed.pattern, /Open connection second/)
    expect(nav.push).toHaveBeenLastCalledWith(
      '/ci-cd?tab=connections&connection=c2&connection_tab=newRepos'
    )
  })
})

describe('Put out of scope', () => {
  it('needs a reason and sends the detected kind and an end date', async () => {
    routeGets([], [])
    api.post.mockResolvedValue({ pattern: 'pay.acme.io', status: 'pending' })
    const user = userEvent.setup()
    wrap(<ScopeExclusionDialog open onOpenChange={() => {}} />)
    await user.type(screen.getByLabelText('What'), '203.0.113.0/24')
    expect(screen.getByText(/Detected: IP range/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Request exclusion' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(/Say why scans must skip it/)
    await user.type(screen.getByLabelText('Reason'), 'partner')
    await user.type(screen.getByLabelText('Ends after (days, optional)'), '30')
    await user.click(screen.getByRole('button', { name: 'Request exclusion' }))
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith(
        '/api/v1/scope/exclusions',
        expect.objectContaining({
          exclusion_type: 'ip_range',
          pattern: '203.0.113.0/24',
          reason: 'partner',
        })
      )
    )
    expect(api.post.mock.calls[0][1].expires_at).toBeTruthy()
    expect(daysFromNow(1, Date.parse('2026-10-07T00:00:00Z'))).toBe('2026-10-08T00:00:00.000Z')
  })
})

describe('Scan approval Off: no approval wording for scope changes', () => {
  it('an exclusion is added, not requested, and applies at once', async () => {
    routeGets([], [], false)
    api.post.mockResolvedValue({ pattern: 'pay.acme.io', status: 'active' })
    const user = userEvent.setup()
    wrap(<ScopeExclusionDialog open onOpenChange={() => {}} />)
    expect(await screen.findByRole('button', { name: 'Add exclusion' })).toBeInTheDocument()
    expect(screen.getByText(/It applies at once/)).toBeInTheDocument()
    expect(screen.queryByText(/Another approver must approve it/)).not.toBeInTheDocument()
    await user.type(screen.getByLabelText('What'), 'pay.acme.io')
    await user.type(screen.getByLabelText('Reason'), 'PCI')
    await user.click(screen.getByRole('button', { name: 'Add exclusion' }))
    await waitFor(() =>
      expect(toast.success).toHaveBeenCalledWith('pay.acme.io is out of scope', undefined)
    )
  })

  it('Strict keeps the request wording', async () => {
    routeGets([], [], true)
    wrap(<ScopeExclusionDialog open onOpenChange={() => {}} />)
    expect(await screen.findByText(/Another approver must approve it/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Request exclusion' })).toBeInTheDocument()
  })

  it('left-over pending changes stay approvable and say why they still wait', async () => {
    routeGets([pendingEntry], [pendingExclusion], false)
    wrap(<ScopeApprovals />)
    expect(await screen.findByTestId('approvals-left-over')).toHaveTextContent(
      /need no approval while scan approval is not required/
    )
    const table = await screen.findByRole('table', { name: 'Changes waiting for approval' })
    expect(within(table).getAllByRole('row')).toHaveLength(3) // header + 2
  })
})

describe('Entry tier ceilings follow governance', () => {
  const entry = {
    ...pendingEntry,
    id: 'e9',
    status: 'active',
    max_tier: 't2',
    pattern: 'deep.acme.io',
  }
  const show = (tierCeilings: boolean) => {
    api.get.mockImplementation((url: string) =>
      Promise.resolve(
        url.includes('/scope/settings')
          ? {
              one_off_max_days: 7,
              approval_policy: { entries_need_approval: tierCeilings, tier_ceilings: tierCeilings },
            }
          : { total: 1, data: [entry] }
      )
    )
    wrap(
      <ScopeEntriesTable
        query={{ search: '', kind: 'all', status: 'all', page: 1, perPage: 20 }}
        searchInput=""
        onSearchInput={() => {}}
        onKindChange={() => {}}
        onStatusChange={() => {}}
        onPagination={() => {}}
      />
    )
  }

  it('outside Strict the column says the scan picks the intensity, with a link to governance', async () => {
    show(false)
    expect(await screen.findByText('Chosen per scan')).toBeInTheDocument()
    expect(screen.queryByText('Intrusive')).not.toBeInTheDocument()
    const note = await screen.findByTestId('scope-tier-per-scan-note')
    expect(note).toHaveTextContent('Entry limits apply only when scans need strict approval')
    expect(within(note).getByRole('link')).toHaveAttribute(
      'href',
      '/settings/scanning/scan-approval'
    )
  })

  it('in Strict the entry ceiling is shown', async () => {
    show(true)
    expect(await screen.findByText('Intrusive')).toBeInTheDocument()
    expect(screen.queryByText('Chosen per scan')).not.toBeInTheDocument()
    expect(screen.queryByTestId('scope-tier-per-scan-note')).not.toBeInTheDocument()
  })
})

describe('removing an entry', () => {
  const tEn = (_k: string, fallback?: string) => fallback ?? ''

  it('says adding it back needs approval only where approvals are on', async () => {
    const { removeEntryText } = await import('../scope-entries-table')
    expect(removeEntryText(tEn, true)).toContain('Adding it back needs approval.')
    expect(removeEntryText(tEn, false)).not.toContain('approval')
    expect(removeEntryText(tEn, false)).toContain('scans stop reaching')
  })
})
