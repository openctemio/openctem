/**
 * Changing what is out of scope: lifting an exclusion asks first and offers
 * Undo, and a member who may not change an entry or an exclusion (it needs
 * access to all assets) sees the control off with that reason.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import type { ApiScopeExclusion, ApiScopeTarget } from '../../api/scope-api.types'

const api = vi.hoisted(() => ({
  setActive: vi.fn(),
  update: vi.fn(),
  settingsAccess: 'none',
  exclusions: [] as unknown[],
  entries: [] as unknown[],
}))
const toasts = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn(), warning: vi.fn() }))
vi.mock('sonner', () => ({ toast: toasts }))
vi.mock('../../api/use-scope-api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../api/use-scope-api')>()),
  useScopeExclusionsApi: () => ({
    data: { data: api.exclusions, total: api.exclusions.length },
    isLoading: false,
  }),
  useScopeTargetsApi: () => ({
    data: { data: api.entries, total: api.entries.length },
    isLoading: false,
  }),
  useScopeSettingsApi: () => ({
    data: {
      approval_policy: { entries_need_approval: false },
      change_access: api.settingsAccess,
    },
  }),
  setScopeExclusionActive: api.setActive,
  updateScopeTarget: api.update,
  invalidateScopeCache: vi.fn(async () => {}),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', name: 'ORG' } }),
}))
vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  useHasPermission: () => true,
  usePermissions: () => ({ permissions: [], can: () => true, tenantRole: 'member' }),
}))

const { ScopeExclusionsTable } = await import('../scope-exclusions-table')
const { ScopeEntriesTable } = await import('../scope-entries-table')
const { approveBlocker } = await import('../scope-approvals')

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}
Element.prototype.scrollIntoView ??= vi.fn()
Element.prototype.hasPointerCapture ??= vi.fn(() => false)
Element.prototype.releasePointerCapture ??= vi.fn()

const REASON = 'Changing this entry needs access to all assets.'
const query = { search: '', kind: 'all', status: 'all', page: 1, perPage: 25 }
const props = {
  query,
  searchInput: '',
  onSearchInput: vi.fn(),
  onKindChange: vi.fn(),
  onStatusChange: vi.fn(),
  onPagination: vi.fn(),
}

const exclusion = (change_access: string) =>
  ({
    id: 'x1',
    pattern: 'pay.example.com',
    exclusion_type: 'domain',
    status: 'active',
    reason: 'Fragile',
    change_access,
  }) as ApiScopeExclusion

const entry = (change_access: string, status = 'active') =>
  ({
    id: 'e1',
    pattern: '*.example.com',
    target_type: 'domain',
    status,
    change_access,
  }) as ApiScopeTarget

async function openMenu(pattern: string) {
  const user = userEvent.setup()
  await user.click(screen.getAllByRole('button', { name: `Actions for ${pattern}` })[0])
  return user
}

beforeEach(() => {
  api.setActive.mockReset().mockResolvedValue({})
  api.update.mockReset().mockResolvedValue({})
  api.settingsAccess = 'none'
  toasts.success.mockReset()
  api.exclusions = [exclusion('all')]
  api.entries = [entry('all')]
})

describe('lifting an exclusion', () => {
  it('sends nothing before the answer, then offers Undo', async () => {
    render(<ScopeExclusionsTable {...props} />)
    const user = await openMenu('pay.example.com')
    await user.click(await screen.findByRole('menuitem', { name: /Lift/ }))
    const dialog = await screen.findByRole('alertdialog')
    expect(within(dialog).getByText('Lift the exclusion pay.example.com?')).toBeInTheDocument()
    expect(api.setActive).not.toHaveBeenCalled()

    await user.click(within(dialog).getByRole('button', { name: 'Lift' }))
    await waitFor(() => expect(api.setActive).toHaveBeenCalledWith('x1', false))
    await waitFor(() => expect(toasts.success).toHaveBeenCalled())
    toasts.success.mock.calls[0][1].action.onClick()
    await waitFor(() => expect(api.setActive).toHaveBeenLastCalledWith('x1', true, false))
  })

  it('does nothing when the answer is no', async () => {
    render(<ScopeExclusionsTable {...props} />)
    const user = await openMenu('pay.example.com')
    await user.click(await screen.findByRole('menuitem', { name: /Lift/ }))
    await user.click(await screen.findByRole('button', { name: 'Cancel' }))
    expect(api.setActive).not.toHaveBeenCalled()
  })
})

describe('putting an exclusion back that would close critical findings', () => {
  const refusal = Object.assign(new Error('This would close critical findings'), {
    code: 'EXCLUSION_CLOSES_CRITICAL_FINDINGS',
    statusCode: 409,
    details: { critical_findings: 3 },
  })
  const ask = async () => {
    api.setActive.mockRejectedValueOnce(refusal)
    api.exclusions = [{ ...exclusion('all'), status: 'inactive', kind: 'not_ours' }]
    render(<ScopeExclusionsTable {...props} />)
    const user = await openMenu('pay.example.com')
    await user.click(screen.getByRole('menuitem', { name: 'Put back in effect' }))
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('This closes 3 open critical')
    return {
      user,
      dialog,
      submit: within(dialog).getByRole('button', { name: 'Put out of scope' }),
    }
  }

  it('shows how many and sends again only after the box is ticked', async () => {
    const { user, dialog, submit } = await ask()
    expect(submit).toBeDisabled()
    await user.click(within(dialog).getByRole('checkbox'))
    await user.click(submit)
    await waitFor(() => expect(api.setActive).toHaveBeenLastCalledWith('x1', true, true))
    await waitFor(() => expect(toasts.success).toHaveBeenCalled())
  })

  it('leaves it as it is when the person stops', async () => {
    const { user, dialog } = await ask()
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    expect(api.setActive).toHaveBeenCalledTimes(1)
    expect(toasts.success).not.toHaveBeenCalled()
    expect(toasts.error).not.toHaveBeenCalled()
  })

  it('asks on Undo too', async () => {
    render(<ScopeExclusionsTable {...props} />)
    const user = await openMenu('pay.example.com')
    await user.click(await screen.findByRole('menuitem', { name: /Lift/ }))
    await user.click(await screen.findByRole('button', { name: 'Lift' }))
    await waitFor(() => expect(toasts.success).toHaveBeenCalled())
    api.setActive.mockRejectedValueOnce(refusal)
    toasts.success.mock.calls[0][1].action.onClick()
    const dialog = await screen.findByRole('alertdialog', { name: /Put pay.example.com out/ })
    await user.click(within(dialog).getByRole('checkbox'))
    await user.click(within(dialog).getByRole('button', { name: 'Put out of scope' }))
    await waitFor(() => expect(api.setActive).toHaveBeenLastCalledWith('x1', true, true))
  })
})

describe('removing an exclusion from the list', () => {
  it('is not offered while the exclusion is in effect, and lifting keeps its words', async () => {
    render(<ScopeExclusionsTable {...props} />)
    await openMenu('pay.example.com')
    // The only act left still sits in the menu: an icon alone does not say it.
    expect(await screen.findByRole('menuitem', { name: /Lift/ })).toBeInTheDocument()
    expect(screen.queryByRole('menuitem', { name: /Remove/ })).not.toBeInTheDocument()
  })

  it.each(['inactive', 'expired', 'rejected', 'pending'])(
    'is offered when it is %s',
    async (status) => {
      api.exclusions = [{ ...exclusion('all'), status }]
      render(<ScopeExclusionsTable {...props} />)
      await openMenu('pay.example.com')
      expect(
        await screen.findByRole('menuitem', { name: 'Remove from the list' })
      ).toBeInTheDocument()
      expect(screen.queryByRole('menuitem', { name: /Lift/ })).not.toBeInTheDocument()
    }
  )
})

describe('a member without access to all assets', () => {
  const off = (name: RegExp) => {
    const item = screen.getByRole('menuitem', { name })
    expect(item).toHaveAttribute('aria-disabled', 'true')
  }

  it.each([
    ['lifting', 'active', /Lift/],
    ['removing', 'inactive', /Remove/],
  ])('sees %s an exclusion off, with the reason', async (_act, status, name) => {
    api.exclusions = [{ ...exclusion('none'), status }]
    render(<ScopeExclusionsTable {...props} />)
    await openMenu('pay.example.com')
    off(name)
    expect(screen.getAllByText(REASON).length).toBeGreaterThan(0)
  })

  it('sees every change of an entry off, with the reason', async () => {
    api.entries = [entry('none')]
    render(<ScopeEntriesTable {...props} />)
    await openMenu('*.example.com')
    off(/Edit/)
    off(/Deactivate/)
    off(/Remove/)
  })

  it('may correct or withdraw their own request, not put it into effect', async () => {
    api.entries = [entry('own_pending', 'pending')]
    render(<ScopeEntriesTable {...props} />)
    await openMenu('*.example.com')
    off(/Put in effect/)
    expect(screen.getByRole('menuitem', { name: /Edit/ })).not.toHaveAttribute('aria-disabled')
    expect(screen.getByRole('menuitem', { name: /Remove/ })).not.toHaveAttribute('aria-disabled')
  })

  it('cannot approve it, and is told why', () => {
    const change = { kind: 'entry' as const, id: 'e1', item: entry('none', 'pending') }
    expect(approveBlocker(change, 'me', { entries: true, exclusions: true })).toBe(REASON)
  })
})

describe('an exclusion that waits for somebody with access to all assets', () => {
  const HINT = /Waits for approval by someone with access to all assets/
  const waiting = {
    ...exclusion('own_pending'),
    status: 'pending',
    needs_full_access: true,
  } as ApiScopeExclusion

  it('says so, and its author may take it back but not put it in effect', async () => {
    api.exclusions = [waiting]
    render(<ScopeExclusionsTable {...props} />)
    expect(screen.getAllByText(HINT).length).toBeGreaterThan(0)
    await openMenu('pay.example.com')
    const act = screen.getByRole('menuitem', { name: /Put in effect/ })
    expect(act).toHaveAttribute('aria-disabled', 'true')
    expect(screen.getByRole('menuitem', { name: /Remove/ })).not.toHaveAttribute('aria-disabled')
  })

  it('says that one waits for a person because it may close critical findings', () => {
    api.exclusions = [
      { ...waiting, needs_full_access: false, needs_confirm: true } as ApiScopeExclusion,
    ]
    render(<ScopeExclusionsTable {...props} />)
    expect(screen.getAllByText(/it may close critical findings/).length).toBeGreaterThan(0)
    expect(screen.queryByText(HINT)).not.toBeInTheDocument()
  })

  it('tells its author that it also covers an address they cannot see', () => {
    api.exclusions = [{ ...waiting, hidden_address: true } as ApiScopeExclusion]
    render(<ScopeExclusionsTable {...props} />)
    expect(screen.getAllByText(/It also covers an address you cannot see/).length).toBeGreaterThan(
      0
    )
    expect(screen.queryByText(HINT)).not.toBeInTheDocument()
  })

  it('is put in effect by a member with access to all assets', async () => {
    api.exclusions = [{ ...waiting, change_access: 'all' } as ApiScopeExclusion]
    api.settingsAccess = 'all'
    render(<ScopeExclusionsTable {...props} />)
    const user = await openMenu('pay.example.com')
    await user.click(screen.getByRole('menuitem', { name: /Put in effect/ }))
    await waitFor(() => expect(api.setActive).toHaveBeenCalledWith('x1', true, false))
  })
})

describe('an entry somebody else changed first', () => {
  it('closes the form, which shows the earlier state, and says so', async () => {
    api.update.mockRejectedValueOnce(
      Object.assign(new Error('refused'), { code: 'SCOPE_ENTRY_CHANGED' })
    )
    api.entries = [entry('all')]
    render(<ScopeEntriesTable {...props} />)
    const user = await openMenu('*.example.com')
    await user.click(screen.getByRole('menuitem', { name: /Edit/ }))
    const form = await screen.findByRole('dialog')
    await user.type(within(form).getAllByRole('textbox')[0], 'corrected')
    await user.click(within(form).getByRole('button', { name: /Save/ }))
    await waitFor(() =>
      expect(toasts.error).toHaveBeenCalledWith(
        expect.stringMatching(/Somebody else changed this in the meantime/)
      )
    )
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })
})

describe('an entry that finds no further names', () => {
  it('sends a limited member to an administrator', async () => {
    api.entries = [{ ...entry('all'), discovery_off: 'ask_administrator' }]
    render(<ScopeEntriesTable {...props} />)
    expect(
      screen.getAllByText('Finds no further names. Ask an administrator to turn it on.').length
    ).toBeGreaterThan(0)
    await openMenu('*.example.com')
    expect(screen.queryByRole('menuitem', { name: /Find further names/ })).not.toBeInTheDocument()
  })

  it('is turned on by a member with access to all assets', async () => {
    api.entries = [{ ...entry('all'), discovery_off: 'can_turn_on' }]
    render(<ScopeEntriesTable {...props} />)
    const user = await openMenu('*.example.com')
    await user.click(screen.getByRole('menuitem', { name: /Find further names/ }))
    await waitFor(() => expect(api.update).toHaveBeenCalledWith('e1', { discovery: true }))
  })
})
